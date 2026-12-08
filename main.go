package main

import (
	"flag"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	configDir, err := os.UserConfigDir()
	if err != nil {
		log.Fatal("cannot determine the user configuration directory")
	}
	defaultConfigPath := filepath.Join(configDir, "veilbridge", "config.json")
	if err := os.MkdirAll(filepath.Dir(defaultConfigPath), 0700); err != nil {
		log.Printf("无法访问配置目录 %s：%v，将使用工作目录", defaultConfigPath, err)
		cwd, _ := os.Getwd()
		defaultConfigPath = filepath.Join(cwd, "veilbridge-config.json")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		log.Fatal("cannot determine the user home directory")
	}
	auditPath := flag.String("audit", filepath.Join(home, ".local", "share", "cover", "redactions.log"), "Cover audit log path")
	configPath := flag.String("config", defaultConfigPath, "VeilBridge local configuration path")
	mode := flag.String("mode", "local", "local, agent, or manager")
	managerURL := flag.String("manager-url", "", "HTTPS manager ingest origin (agent mode)")
	node := flag.String("node", "", "operator-assigned node ID (agent mode)")
	tokenFile := flag.String("token-file", "", "file containing the shared ingest token (agent and manager modes)")
	interval := flag.Duration("interval", time.Minute, "reporting interval (agent mode)")
	once := flag.Bool("once", false, "send one report and exit (agent mode)")
	ingestAddr := flag.String("ingest-listen", "127.0.0.1:8321", "HTTPS ingest address (manager mode)")
	certFile := flag.String("tls-cert", "", "TLS certificate file (manager mode)")
	keyFile := flag.String("tls-key", "", "TLS private key file (manager mode)")
	flag.Parse()

	switch *mode {
	case "local":
		server := newServer("127.0.0.1:8318", localApplicationHandler(*auditPath, *configPath))
		server.WriteTimeout = 6 * time.Minute
		log.Fatal(server.ListenAndServe())
	case "agent", "manager":
	default:
		log.Fatal("mode must be local, agent, or manager")
	}
	contents, err := os.ReadFile(*tokenFile)
	if err != nil {
		log.Fatal("cannot read ingest token file")
	}
	token := strings.TrimSpace(string(contents))
	if !validToken(token) {
		log.Fatal("ingest token must contain 32–128 printable ASCII characters without spaces")
	}
	if *mode == "manager" {
		if *certFile == "" || *keyFile == "" {
			log.Fatal("manager mode requires a TLS certificate and private key for ingest")
		}
		store := newSnapshotStore()
		go func() {
			log.Fatal(newServer(*ingestAddr, ingestHandler(store, token)).ListenAndServeTLS(*certFile, *keyFile))
		}()
		log.Fatal(newServer("127.0.0.1:8320", managerHandler(store)).ListenAndServe())
	}
	endpoint, err := reportEndpoint(*managerURL)
	if err != nil || !nodePattern.MatchString(*node) || *interval < 15*time.Second || *interval > 2*time.Minute {
		log.Fatal("agent requires an HTTPS origin, a node ID (1–64 letters, digits, dots, underscores or hyphens), and an interval of 15s–2m")
	}
	client := reportClient()
	for {
		err := reportAudit(client, endpoint, token, *node, *auditPath)
		if err != nil {
			if *once {
				log.Fatal(err)
			}
			log.Print(err)
		}
		if *once {
			return
		}
		time.Sleep(*interval)
	}
}

func newServer(address string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              address,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
}
