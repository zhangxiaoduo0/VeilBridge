package main

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

var nodePattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

type metricSnapshot struct {
	Node       string      `json:"node"`
	ObservedAt time.Time   `json:"observed_at"`
	Requests   int         `json:"requests"`
	Replaced   int64       `json:"replaced"`
	Failures   int         `json:"failures"`
	P95        *int        `json:"p95_ms,omitempty"`
	Statuses   map[int]int `json:"statuses"`
}

type snapshotStore struct {
	mu     sync.RWMutex
	byNode map[string]metricSnapshot
}

func newSnapshotStore() *snapshotStore {
	return &snapshotStore{byNode: make(map[string]metricSnapshot)}
}

func (store *snapshotStore) add(snapshot metricSnapshot, now time.Time) bool {
	store.mu.Lock()
	defer store.mu.Unlock()
	for node, previous := range store.byNode {
		if now.Sub(previous.ObservedAt) > 24*time.Hour {
			delete(store.byNode, node)
		}
	}
	if _, exists := store.byNode[snapshot.Node]; !exists && len(store.byNode) >= 10000 {
		return false
	}
	if previous, exists := store.byNode[snapshot.Node]; !exists || snapshot.ObservedAt.After(previous.ObservedAt) {
		store.byNode[snapshot.Node] = snapshot
	}
	return true
}

func (store *snapshotStore) list(now time.Time) []metricSnapshot {
	store.mu.RLock()
	defer store.mu.RUnlock()
	result := make([]metricSnapshot, 0, len(store.byNode))
	for _, snapshot := range store.byNode {
		if now.Sub(snapshot.ObservedAt) <= 24*time.Hour {
			result = append(result, snapshot)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Node < result[j].Node })
	return result
}

func reportClient() *http.Client {
	return &http.Client{
		Timeout:       10 * time.Second,
		Transport:     &http.Transport{TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func reportEndpoint(origin string) (string, error) {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.ForceQuery || parsed.RawQuery != "" || strings.Contains(origin, "#") || (parsed.EscapedPath() != "" && parsed.EscapedPath() != "/") {
		return "", errors.New("manager must be an HTTPS origin without credentials, path, query, or fragment")
	}
	return (&url.URL{Scheme: "https", Host: parsed.Host, Path: "/api/v1/snapshot"}).String(), nil
}

func reportAudit(client *http.Client, endpoint, token, node, path string) error {
	summary, err := summarizeAudit(path)
	if err != nil {
		return errors.New("cannot read local audit aggregates")
	}
	snapshot := metricSnapshot{
		Node: node, ObservedAt: time.Now().UTC(), Requests: summary.Requests,
		Replaced: summary.Replaced, Failures: summary.Failures,
		P95: summary.P95, Statuses: summary.Statuses,
	}
	body, err := json.Marshal(snapshot)
	if err != nil {
		return errors.New("cannot encode local aggregates")
	}
	request, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(string(body)))
	if err != nil {
		return errors.New("cannot create manager request")
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return errors.New("cannot reach the HTTPS manager")
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1024))
	if response.StatusCode != http.StatusAccepted {
		return errors.New("manager did not accept the aggregate snapshot")
	}
	return nil
}

func ingestHandler(store *snapshotStore, token string) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/api/v1/snapshot" {
			http.NotFound(writer, request)
			return
		}
		if request.Method != http.MethodPost {
			writer.Header().Set("Allow", http.MethodPost)
			http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !validBearer(request, token) {
			http.Error(writer, "unauthorized", http.StatusUnauthorized)
			return
		}
		request.Body = http.MaxBytesReader(writer, request.Body, 16<<10)
		var snapshot metricSnapshot
		if decodeJSON(request.Body, &snapshot, true) != nil || !validSnapshot(snapshot, time.Now()) {
			http.Error(writer, "invalid aggregate snapshot", http.StatusBadRequest)
			return
		}
		if !store.add(snapshot, time.Now().UTC()) {
			http.Error(writer, "node capacity reached", http.StatusServiceUnavailable)
			return
		}
		writer.WriteHeader(http.StatusAccepted)
	})
}

func validBearer(request *http.Request, token string) bool {
	provided := strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer ")
	if len(provided) != len(token) || provided == request.Header.Get("Authorization") {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(token)) == 1
}

func validSnapshot(snapshot metricSnapshot, now time.Time) bool {
	if !nodePattern.MatchString(snapshot.Node) || snapshot.ObservedAt.IsZero() || snapshot.ObservedAt.Before(now.Add(-5*time.Minute)) || snapshot.ObservedAt.After(now.Add(time.Minute)) || snapshot.Requests < 0 || snapshot.Requests > 1_000_000_000 || snapshot.Replaced < 0 || snapshot.Replaced > 1_000_000_000_000 || snapshot.Failures < 0 || snapshot.Failures > snapshot.Requests || len(snapshot.Statuses) > 500 {
		return false
	}
	for status, count := range snapshot.Statuses {
		if status < 100 || status > 599 || count < 0 || count > snapshot.Requests {
			return false
		}
	}
	return snapshot.P95 == nil || (*snapshot.P95 >= 0 && *snapshot.P95 <= 86_400_000)
}

func decodeJSON(reader io.Reader, target any, disallowUnknown bool) error {
	decoder := json.NewDecoder(reader)
	if disallowUnknown {
		decoder.DisallowUnknownFields()
	}
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("request must contain exactly one JSON value")
	}
	return nil
}

func validToken(token string) bool {
	if len(token) < 32 || len(token) > 128 {
		return false
	}
	for _, char := range token {
		if char < 0x21 || char > 0x7e {
			return false
		}
	}
	return true
}
