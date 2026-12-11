package main

import (
	"embed"
	"html/template"
	"io"
	"log"
	"net/http"
	"time"
)

//go:embed dashboard.html manager.html servers.html chat.html console.css dialogs.css app.js chat-ui.js web-assets/*.js web-assets/*.css web-assets/*-LICENSE.txt
var assets embed.FS

var dashboards = template.Must(template.ParseFS(assets, "dashboard.html", "manager.html"))
var appTemplates = template.Must(template.ParseFS(assets, "servers.html", "chat.html"))

type localView struct {
	Audit       auditSummary
	CoverOnline bool
	AuditError  bool
}

func dashboardHandler(auditPath string) http.Handler {
	client := &http.Client{
		Timeout:       400 * time.Millisecond,
		Transport:     &http.Transport{},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return localHandler(auditPath, func(request *http.Request) bool {
		probe, err := http.NewRequestWithContext(request.Context(), http.MethodGet, "http://127.0.0.1:8317/__cover/health", nil)
		if err != nil {
			return false
		}
		response, err := client.Do(probe)
		if err != nil {
			return false
		}
		defer response.Body.Close()
		var health struct {
			Service string `json:"service"`
		}
		return response.StatusCode == http.StatusOK && decodeJSON(io.LimitReader(response.Body, 1024), &health, false) == nil && health.Service == "cover"
	})
}

func localHandler(auditPath string, online func(*http.Request) bool) http.Handler {
	return consoleHandler("8318", "dashboard.html", func(request *http.Request) (any, int) {
		summary, err := summarizeAudit(auditPath)
		status := http.StatusOK
		if err != nil {
			status = http.StatusServiceUnavailable
		}
		return localView{Audit: summary, CoverOnline: online(request), AuditError: err != nil}, status
	})
}

func managerHandler(store *snapshotStore) http.Handler {
	return consoleHandler("8320", "manager.html", func(*http.Request) (any, int) {
		return store.list(time.Now()), http.StatusOK
	})
}

func consoleHandler(port, page string, view func(*http.Request) (any, int)) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Host != "127.0.0.1:"+port && request.Host != "localhost:"+port {
			http.Error(writer, "invalid host", http.StatusForbidden)
			return
		}
		if request.URL.Path != "/" && request.URL.Path != "/console.css" && !(port == "8318" && request.URL.Path == "/status") {
			http.NotFound(writer, request)
			return
		}
		if request.Method != http.MethodGet && request.Method != http.MethodHead {
			writer.Header().Set("Allow", "GET, HEAD")
			http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		writer.Header().Set("Cache-Control", "no-store")
		writer.Header().Set("X-Content-Type-Options", "nosniff")
		writer.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self' https:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		if request.URL.Path == "/console.css" {
			stylesheet, _ := assets.ReadFile("console.css")
			writer.Header().Set("Content-Type", "text/css; charset=utf-8")
			if request.Method == http.MethodGet {
				_, _ = writer.Write(stylesheet)
			}
			return
		}
		data, status := view(request)
		writer.Header().Set("Content-Type", "text/html; charset=utf-8")
		writer.WriteHeader(status)
		if request.Method == http.MethodHead {
			return
		}
		if err := dashboards.ExecuteTemplate(writer, page, data); err != nil {
			log.Print("dashboard response interrupted")
		}
	})
}
