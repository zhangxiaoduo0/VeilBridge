package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type chatRun struct {
	ID           string    `json:"id"`
	ServerID     string    `json:"server_id"`
	SessionID    string    `json:"session_id"`
	BaseRevision int       `json:"base_revision"`
	ReplyID      int       `json:"reply_id,omitempty"`
	Question     string    `json:"question"`
	Status       string    `json:"status"`
	RoundCount   int       `json:"round_count,omitempty"`
	Started      time.Time `json:"started"`
}

type chatRoundTool struct {
	Label      string `json:"label"`
	Status     string `json:"status"`
	DurationMS int64  `json:"duration_ms,omitempty"`
}

type chatRound struct {
	Number     int             `json:"number"`
	Text       string          `json:"text"`
	Final      bool            `json:"final,omitempty"`
	Tools      []chatRoundTool `json:"tools"`
	DurationMS int64           `json:"duration_ms,omitempty"`
}

func (store *conversationStore) runDirectory(serverID, sessionID string) string {
	return filepath.Join(filepath.Dir(store.config.path), "chat-runs", serverID, sessionID)
}

func (store *conversationStore) writeSealed(path string, value any) error {
	plain, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(plain) > 2<<20 {
		return errors.New("诊断轮次过大，无法加密保存")
	}
	store.config.mu.Lock()
	sealer, err := store.config.configSealer()
	store.config.mu.Unlock()
	if err != nil {
		return err
	}
	envelope, err := sealConfig(sealer, plain)
	if err != nil {
		return err
	}
	data, err := json.Marshal(envelope)
	if err != nil {
		return err
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(directory, ".run-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(data); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func (store *conversationStore) readSealed(path string, value any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if len(data) > 4<<20 {
		return errors.New("诊断记录过大")
	}
	var envelope sealedConfig
	if err := json.Unmarshal(data, &envelope); err != nil {
		return err
	}
	store.config.mu.Lock()
	sealer, err := store.config.configSealer()
	store.config.mu.Unlock()
	if err != nil {
		return err
	}
	plain, err := envelope.decrypt(sealer)
	if err != nil {
		return err
	}
	return json.Unmarshal(plain, value)
}

func (store *conversationStore) runPath(run chatRun) string {
	return filepath.Join(store.runDirectory(run.ServerID, run.SessionID), run.ID+".json")
}

func (store *conversationStore) roundPath(run chatRun, number int) string {
	return filepath.Join(store.runDirectory(run.ServerID, run.SessionID), run.ID, strconv.Itoa(number)+".json")
}

func (store *conversationStore) readRun(serverID, sessionID, runID string) (chatRun, error) {
	run := chatRun{ServerID: serverID, SessionID: sessionID, ID: runID}
	if !serverIDPattern.MatchString(serverID) || !serverIDPattern.MatchString(sessionID) || !serverIDPattern.MatchString(runID) {
		return run, os.ErrNotExist
	}
	path := store.runPath(run)
	if err := store.readSealed(path, &run); err != nil {
		return run, err
	}
	if run.ServerID != serverID || run.SessionID != sessionID || run.ID != runID {
		return run, errors.New("诊断记录与会话不匹配")
	}
	if _, active := store.activeRuns[run.ID]; run.Status == "running" && !active {
		run.Status = "interrupted"
	}
	return run, nil
}

func (store *conversationStore) listRuns(serverID, sessionID string) ([]chatRun, error) {
	entries, err := os.ReadDir(store.runDirectory(serverID, sessionID))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var runs []chatRun
	for _, entry := range entries {
		id := strings.TrimSuffix(entry.Name(), ".json")
		if entry.IsDir() || entry.Name() != id+".json" || !serverIDPattern.MatchString(id) {
			continue
		}
		run, err := store.readRun(serverID, sessionID, id)
		if err != nil {
			return nil, err
		}
		runs = append(runs, run)
	}
	sort.Slice(runs, func(left, right int) bool { return runs[left].Started.Before(runs[right].Started) })
	return runs, nil
}

type roundRecorder struct {
	store         *conversationStore
	run           chatRun
	current       chatRound
	started       bool
	finished      bool
	closed        bool
	answerSaved   bool
	startedAt     time.Time
	toolStartedAt time.Time
}

func (store *conversationStore) startRun(session conversation, question string) (*roundRecorder, error) {
	id, err := randomID()
	if err != nil {
		return nil, err
	}
	run := chatRun{ID: id, ServerID: session.ServerID, SessionID: session.ID, BaseRevision: session.Revision,
		ReplyID: len(session.Messages)/2 + 1, Question: question, Status: "running", Started: time.Now().UTC()}
	store.mu.Lock()
	defer store.mu.Unlock()
	current, err := store.checkRevision(session.ServerID, session.ID, session.Revision)
	if err != nil {
		return nil, err
	}
	if run.ReplyID != len(current.Messages)/2+1 {
		return nil, errConversationConflict
	}
	for _, active := range store.activeRuns {
		if active.ServerID == session.ServerID && active.SessionID == session.ID {
			return nil, errConversationConflict
		}
	}
	if err := store.writeSealed(store.runPath(run), run); err != nil {
		return nil, err
	}
	if store.activeRuns == nil {
		store.activeRuns = make(map[string]chatRun)
	}
	store.activeRuns[id] = run
	return &roundRecorder{store: store, run: run}, nil
}

func (recorder *roundRecorder) flush() error {
	if !recorder.started || !recorder.finished {
		return nil
	}
	recorder.store.mu.Lock()
	defer recorder.store.mu.Unlock()
	if _, err := recorder.store.checkRevision(recorder.run.ServerID, recorder.run.SessionID, recorder.run.BaseRevision); err != nil {
		return err
	}
	return recorder.store.writeSealed(recorder.store.roundPath(recorder.run, recorder.current.Number), recorder.current)
}

func (recorder *roundRecorder) receive(kind, text string) error {
	switch kind {
	case "round":
		if err := recorder.flush(); err != nil {
			return err
		}
		recorder.current = chatRound{Number: recorder.current.Number + 1, Tools: []chatRoundTool{}}
		recorder.started, recorder.finished = true, false
		recorder.startedAt = time.Now()
	case "draft":
		recorder.current.Text += text
	case "draft_reset":
		recorder.finished = true
		recorder.current.DurationMS = time.Since(recorder.startedAt).Milliseconds()
		if err := recorder.flush(); err != nil {
			return err
		}
	case "delta":
		recorder.current.Text = ""
		recorder.current.Final, recorder.finished = true, true
		recorder.current.DurationMS = time.Since(recorder.startedAt).Milliseconds()
	case "tool_start":
		recorder.current.Tools = append(recorder.current.Tools, chatRoundTool{Label: text, Status: "running"})
		recorder.toolStartedAt = time.Now()
		if err := recorder.flush(); err != nil {
			return err
		}
	case "tool_done", "tool_failed", "tool_partial":
		if count := len(recorder.current.Tools); count > 0 {
			recorder.current.Tools[count-1].Status = map[string]string{"tool_done": "returned", "tool_failed": "failed", "tool_partial": "partial"}[kind]
			if !recorder.toolStartedAt.IsZero() {
				recorder.current.Tools[count-1].DurationMS = time.Since(recorder.toolStartedAt).Milliseconds()
			}
		}
		if err := recorder.flush(); err != nil {
			return err
		}
	case "tool_skipped":
		recorder.current.Tools = append(recorder.current.Tools, chatRoundTool{Label: text, Status: "skipped"})
		if err := recorder.flush(); err != nil {
			return err
		}
	}
	return nil
}

func (recorder *roundRecorder) commitFinal() error {
	if err := recorder.flush(); err != nil {
		return err
	}
	if recorder.started && recorder.finished {
		recorder.run.RoundCount = recorder.current.Number
	}
	recorder.run.Status = "saving"
	recorder.store.mu.Lock()
	defer recorder.store.mu.Unlock()
	if _, err := recorder.store.checkRevision(recorder.run.ServerID, recorder.run.SessionID, recorder.run.BaseRevision); err != nil {
		return err
	}
	if err := recorder.store.writeSealed(recorder.store.runPath(recorder.run), recorder.run); err != nil {
		return err
	}
	recorder.finished = false
	return nil
}

func (recorder *roundRecorder) finish(status string, replyID int) error {
	if recorder.closed {
		return nil
	}
	recorder.closed = true
	defer func() {
		recorder.store.mu.Lock()
		delete(recorder.store.activeRuns, recorder.run.ID)
		recorder.store.mu.Unlock()
	}()
	if recorder.answerSaved {
		return nil
	}
	if status != "completed" && len(recorder.current.Tools) > 0 {
		tool := &recorder.current.Tools[len(recorder.current.Tools)-1]
		if tool.Status == "running" {
			tool.Status = "stopped"
			if !recorder.toolStartedAt.IsZero() {
				tool.DurationMS = time.Since(recorder.toolStartedAt).Milliseconds()
			}
		}
	}
	if err := recorder.flush(); err != nil {
		return err
	}
	if recorder.started && recorder.finished {
		recorder.run.RoundCount = recorder.current.Number
	}
	recorder.run.Status = status
	if replyID > 0 {
		recorder.run.ReplyID = replyID
	}
	recorder.store.mu.Lock()
	defer recorder.store.mu.Unlock()
	if _, err := recorder.store.read(recorder.run.ServerID, recorder.run.SessionID); err != nil {
		return err
	}
	return recorder.store.writeSealed(recorder.store.runPath(recorder.run), recorder.run)
}

func (store *conversationStore) saveAgentTurn(session *conversation, question, answer string, recorder *roundRecorder) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	if _, err := store.checkRevision(session.ServerID, session.ID, session.Revision); err != nil {
		return err
	}
	if len(session.Messages) == 0 {
		title := []rune(question)
		if len(title) > 30 {
			title = title[:30]
		}
		session.Title = string(title)
	}
	session.Messages = append(session.Messages, chatMessage{Role: "user", Content: question}, chatMessage{Role: "assistant", Content: answer})
	session.Revision++
	session.Updated = time.Now().UTC()
	if err := store.write(*session); err != nil {
		return err
	}
	recorder.answerSaved = true
	recorder.run.Status, recorder.run.ReplyID = "completed", len(session.Messages)/2
	if err := store.writeSealed(store.runPath(recorder.run), recorder.run); err != nil {
		return err
	}
	recorder.closed = true
	delete(store.activeRuns, recorder.run.ID)
	return nil
}

func chatRoundsHandler(store *conversationStore) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		if !validAPIRequest(writer, request, false) {
			return
		}
		serverID, sessionID, runID := request.URL.Query().Get("server_id"), request.URL.Query().Get("session_id"), request.URL.Query().Get("run_id")
		if !serverIDPattern.MatchString(serverID) || !serverIDPattern.MatchString(sessionID) || !serverIDPattern.MatchString(runID) {
			http.Error(writer, "诊断记录标识无效", http.StatusBadRequest)
			return
		}
		store.mu.Lock()
		defer store.mu.Unlock()
		session, err := store.read(serverID, sessionID)
		if err != nil {
			writeConversationError(writer, request, err)
			return
		}
		run, err := store.readRun(serverID, sessionID, runID)
		if err != nil {
			writeConversationError(writer, request, err)
			return
		}
		runs := []chatRun{run}
		reconcileChatRuns(session, runs)
		run = runs[0]
		if raw := request.URL.Query().Get("round"); raw != "" {
			number, err := strconv.Atoi(raw)
			if err != nil || number < 1 || strconv.Itoa(number) != raw {
				http.Error(writer, "轮次无效", http.StatusBadRequest)
				return
			}
			var round chatRound
			if err := store.readSealed(store.roundPath(run, number), &round); err != nil {
				if errors.Is(err, os.ErrNotExist) && run.Status == "completed" && number == run.RoundCount {
					writeJSON(writer, 200, chatRound{Number: number, Final: true, Tools: []chatRoundTool{}})
					return
				}
				writeConversationError(writer, request, err)
				return
			}
			if round.Number != number {
				http.Error(writer, "诊断轮次无效", http.StatusInternalServerError)
				return
			}
			if run.Status != "completed" {
				round.Final = false
				for index := range round.Tools {
					if round.Tools[index].Status == "running" && run.Status != "running" {
						round.Tools[index].Status = "stopped"
					}
				}
			}
			writeJSON(writer, 200, round)
			return
		}
		entries, err := os.ReadDir(filepath.Join(store.runDirectory(serverID, sessionID), runID))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			http.Error(writer, "无法读取诊断轮次", 500)
			return
		}
		numbers := []int{}
		for _, entry := range entries {
			name := strings.TrimSuffix(entry.Name(), ".json")
			number, err := strconv.Atoi(name)
			if !entry.IsDir() && err == nil && number > 0 && entry.Name() == fmt.Sprintf("%d.json", number) {
				numbers = append(numbers, number)
			}
		}
		if run.Status == "completed" && run.RoundCount > 0 {
			found := false
			for _, number := range numbers {
				found = found || number == run.RoundCount
			}
			if !found {
				numbers = append(numbers, run.RoundCount)
			}
		}
		sort.Ints(numbers)
		writeJSON(writer, 200, numbers)
	}
}

func (store *conversationStore) deleteRuns(serverID, sessionID string) error {
	directory := store.runDirectory(serverID, sessionID)
	info, err := os.Lstat(directory)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("诊断记录目录无效")
	}
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.Type().IsRegular() && strings.HasSuffix(name, ".json") && serverIDPattern.MatchString(strings.TrimSuffix(name, ".json")) {
			if err := os.Remove(filepath.Join(directory, name)); err != nil {
				return err
			}
		}
		if !entry.IsDir() || !serverIDPattern.MatchString(name) {
			continue
		}
		roundDir := filepath.Join(directory, name)
		rounds, err := os.ReadDir(roundDir)
		if err != nil {
			return err
		}
		for _, round := range rounds {
			base := strings.TrimSuffix(round.Name(), ".json")
			number, err := strconv.Atoi(base)
			if round.Type().IsRegular() && err == nil && number > 0 && round.Name() == strconv.Itoa(number)+".json" {
				if err := os.Remove(filepath.Join(roundDir, round.Name())); err != nil {
					return err
				}
			}
		}
		if err := os.Remove(roundDir); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return os.Remove(directory)
}
