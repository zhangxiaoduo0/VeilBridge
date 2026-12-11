package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"openstudy/cmd"
)

func main() {
	if len(os.Args) > 1 && !cmd.IsController() && strings.HasPrefix(os.Args[1], "-") && os.Args[1] != "-h" && os.Args[1] != "--help" {
		legacyMain()
		return
	}
	if err := cmd.Execute(context.Background(), runLocalServer); err != nil {
		os.Exit(1)
	}
}

func runLocalServer(parent context.Context, configPath, auditPath string) error {
	configDir, err := os.UserConfigDir()
	if err != nil {
		return fmt.Errorf("无法确定用户配置目录：%w", err)
	}

	tlsConfig, err := loadOrGenerateTLSConfig(configDir)
	if err != nil {
		return fmt.Errorf("无法加载 TLS 证书：%w", err)
	}

	baseListener, err := net.Listen("tcp4", cmd.LocalAddress)
	if err != nil {
		return fmt.Errorf("无法监听 %s：%w", cmd.LocalAddress, err)
	}
	defer baseListener.Close()

	listener := tls.NewListener(baseListener, tlsConfig)

	if configPath == "" {
		configPath = filepath.Join(configDir, "veilbridge", "config.json")
	}
	if err := os.MkdirAll(filepath.Dir(configPath), 0700); err != nil {
		return fmt.Errorf("无法创建本地配置目录，请检查权限或指定可写的 --config 路径：%w", err)
	}
	if auditPath == "" {
		auditPath, err = defaultAuditPath()
		if err != nil {
			return err
		}
	}

	ctx, cancel := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer cancel()
	server := newServer(cmd.LocalAddress, localApplicationHandlerWithShutdown(auditPath, configPath, cancel))
	server.WriteTimeout = agentTimeout + 2*time.Minute
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	log.Printf("VeilBridge 正在监听 %s", cmd.LocalURL)
	select {
	case err := <-served:
		return err
	case <-ctx.Done():
		shutdownCtx, release := context.WithTimeout(context.Background(), 10*time.Second)
		defer release()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
			return fmt.Errorf("VeilBridge 关闭超时：%w", err)
		}
		if err := <-served; !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

func defaultAuditPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("无法确定用户主目录：%w", err)
	}
	return filepath.Join(home, ".local", "share", "cover", "redactions.log"), nil
}

func legacyMain() {
	auditPath := flag.String("audit", "", "Cover audit log path")
	configPath := flag.String("config", "", "VeilBridge local configuration path")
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
		if err := runLocalServer(context.Background(), *configPath, *auditPath); err != nil {
			log.Fatal(err)
		}
		return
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
	if *auditPath == "" {
		*auditPath, err = defaultAuditPath()
		if err != nil {
			log.Fatal(err)
		}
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
