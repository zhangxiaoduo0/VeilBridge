package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"openstudy/internal/hosthelper"
)

func evidenceDirectory(config *configStore, serverID, sessionID string) string {
	return filepath.Join(filepath.Dir(config.path), "evidence", serverID, sessionID)
}

func evidenceHandler(store *conversationStore) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || !validAPIRequest(writer, request, true) {
			if request.Method != http.MethodPost {
				http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
			}
			return
		}
		var input struct {
			ServerID  string `json:"server_id"`
			SessionID string `json:"session_id"`
		}
		if decodeAPIJSON(writer, request, &input) != nil || !serverIDPattern.MatchString(input.ServerID) || !serverIDPattern.MatchString(input.SessionID) {
			http.Error(writer, "证据会话无效", http.StatusBadRequest)
			return
		}
		store.mu.Lock()
		defer store.mu.Unlock()
		if _, err := store.read(input.ServerID, input.SessionID); err != nil {
			writeConversationError(writer, request, err)
			return
		}
		directory := evidenceDirectory(store.config, input.ServerID, input.SessionID)
		entries, err := os.ReadDir(directory)
		if errors.Is(err, os.ErrNotExist) {
			writer.WriteHeader(http.StatusNoContent)
			return
		}
		if err != nil {
			http.Error(writer, "无法读取证据目录", http.StatusInternalServerError)
			return
		}
		for _, entry := range entries {
			if entry.Type().IsRegular() && strings.HasPrefix(entry.Name(), ".auth-") && strings.HasSuffix(entry.Name(), ".sealed.json") {
				if err := os.Remove(filepath.Join(directory, entry.Name())); err != nil {
					http.Error(writer, "无法删除全部证据副本，请重试", http.StatusInternalServerError)
					return
				}
			}
		}
		writer.WriteHeader(http.StatusNoContent)
	}
}

func (store *conversationStore) archiveEvidence(session conversation, report hosthelper.Report) error {
	if !serverIDPattern.MatchString(session.ServerID) || !serverIDPattern.MatchString(session.ID) || report.Kind != "auth_query" || len(report.Evidence) == 0 || len(report.Evidence) > hosthelper.MaxEvidence {
		return errors.New("证据数据无效")
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if _, err := store.checkRevision(session.ServerID, session.ID, session.Revision); err != nil {
		return err
	}
	plain, err := json.Marshal(struct {
		ServerID  string            `json:"server_id"`
		SessionID string            `json:"session_id"`
		Report    hosthelper.Report `json:"report"`
	}{session.ServerID, session.ID, report})
	if err != nil {
		return err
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
	directory := evidenceDirectory(store.config, session.ServerID, session.ID)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(directory, ".auth-*.sealed.json")
	if err != nil {
		return err
	}
	err = json.NewEncoder(file).Encode(envelope)
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(file.Name())
	}
	return err
}
