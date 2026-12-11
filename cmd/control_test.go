package cmd

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestControlClientReportsHTTPSReadiness(test *testing.T) {
	for _, fixture := range []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"ready", http.StatusOK, `{"service":"veilbridge"}`, nil},
		{"configuration unavailable", http.StatusServiceUnavailable, `{"service":"veilbridge","error":"config_unavailable"}`, errLocalConfigUnavailable},
	} {
		test.Run(fixture.name, func(test *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.Method != http.MethodGet || request.URL.Path != "/api/health" {
					test.Errorf("unexpected readiness request: %s %s", request.Method, request.URL.Path)
				}
				writer.WriteHeader(fixture.status)
				_, _ = io.WriteString(writer, fixture.body)
			}))
			defer server.Close()
			client := newControlClient()
			client.baseURL = server.URL
			if err := client.ping(test.Context()); !errors.Is(err, fixture.want) {
				test.Fatalf("readiness returned %v, want %v", err, fixture.want)
			}
		})
	}
}

func TestControlClientStopsUnavailableConfiguration(test *testing.T) {
	var stopping atomic.Bool
	server := httptest.NewUnstartedServer(nil)
	server.Config.Handler = http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/shutdown":
			if request.Method != http.MethodPost || request.Header.Get("Origin") != "https://"+request.Host ||
				request.Header.Get("Content-Type") != "application/json" {
				test.Error("shutdown request did not match the local API contract")
				http.Error(writer, "invalid request", http.StatusBadRequest)
				return
			}
			stopping.Store(true)
			writer.WriteHeader(http.StatusNoContent)
		case "/api/health":
			writer.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(writer, `{"service":"veilbridge","error":"config_unavailable"}`)
			if stopping.Load() {
				_ = server.Listener.Close()
			}
		default:
			http.NotFound(writer, request)
		}
	})
	server.StartTLS()
	defer server.Close()
	client := newControlClient()
	client.baseURL = server.URL
	ctx, cancel := context.WithTimeout(test.Context(), 5*time.Second)
	defer cancel()
	if err := client.shutdown(ctx); err != nil {
		test.Fatalf("shutdown failed while settings were unavailable: %v", err)
	}
}
