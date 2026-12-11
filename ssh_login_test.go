package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestSSHWithoutFingerprintOrKnownHostsRequiresConfirmation(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if _, err := sshHostVerification(""); err == nil {
		t.Fatal("SSH must require explicit host fingerprint confirmation when no trusted key exists")
	}
}

func TestFetchedHostFingerprintWorksWithMultipleHostKeyTypes(t *testing.T) {
	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edSigner, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaSigner, err := ssh.NewSignerFromKey(ecdsaKey)
	if err != nil {
		t.Fatal(err)
	}
	_, clientKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientSigner, err := ssh.NewSignerFromKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	authAttempts := make(chan struct{}, 4)
	target := &ssh.ServerConfig{
		PublicKeyCallback: func(metadata ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			authAttempts <- struct{}{}
			if metadata.User() != "operator" || ssh.FingerprintSHA256(key) != ssh.FingerprintSHA256(clientSigner.PublicKey()) {
				return nil, errors.New("unexpected public key authentication")
			}
			return nil, nil
		},
	}
	target.AddHostKey(ecdsaSigner)
	target.AddHostKey(edSigner)
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	address := listener.Addr().(*net.TCPAddr)
	finished := make(chan error, 2)
	go func() {
		for range 2 {
			finished <- serveTestSSH(listener, target, "printf 'VEILBRIDGE_SSH_OK\\n'", func(channel ssh.Channel) error {
				_, err := io.WriteString(channel, "VEILBRIDGE_SSH_OK\n")
				return err
			}, 0)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	fingerprint, err := fetchHostFingerprint(ctx, address.IP.String(), address.Port)
	if err != nil {
		t.Fatal(err)
	}
	if <-finished == nil || len(authAttempts) != 0 {
		t.Fatal("probe must stop before authentication")
	}
	server := serverRecord{Name: "fixture", Address: address.IP.String(), Port: address.Port, User: "operator", AuthMethod: "key",
		HostFingerprint: fingerprint, credential: sshCredential{auth: ssh.PublicKeys(clientSigner)}}
	if err := testSSH(ctx, server); err != nil {
		t.Fatalf("fingerprint obtained from a multi-key SSH server did not work for login: %v", err)
	}
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if fingerprint != ssh.FingerprintSHA256(edSigner.PublicKey()) {
		t.Fatal("expected the configured host-key preference to select ED25519")
	}
}

func TestSSHPasswordAndPrivateKeyLogin(t *testing.T) {
	useEphemeralKey(t)
	const password = "synthetic-ssh-password"
	const passphrase = "synthetic-key-passphrase"
	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privateSigner, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	privateBlock, err := ssh.MarshalPrivateKeyWithPassphrase(privateKey, "synthetic", []byte(passphrase))
	if err != nil {
		t.Fatal(err)
	}
	keyText := string(pem.EncodeToMemory(privateBlock))
	if _, err := (sshLoginInput{PrivateKey: keyText}).credential("key"); err == nil {
		t.Fatal("protected private key accepted without its passphrase")
	}
	for _, fixture := range []struct {
		method string
		login  sshLoginInput
	}{
		{"password", sshLoginInput{Password: password}},
		{"key", sshLoginInput{PrivateKey: keyText, Passphrase: passphrase}},
	} {
		t.Run(fixture.method, func(t *testing.T) {
			var authenticated bool
			target := &ssh.ServerConfig{
				PasswordCallback: func(metadata ssh.ConnMetadata, received []byte) (*ssh.Permissions, error) {
					if fixture.method != "password" || metadata.User() != "operator" || string(received) != password {
						return nil, errors.New("unexpected password authentication")
					}
					authenticated = true
					return nil, nil
				},
				PublicKeyCallback: func(metadata ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
					if fixture.method != "key" || metadata.User() != "operator" || ssh.FingerprintSHA256(key) != ssh.FingerprintSHA256(privateSigner.PublicKey()) {
						return nil, errors.New("unexpected public key authentication")
					}
					authenticated = true
					return nil, nil
				},
			}
			target.AddHostKey(hostSigner)
			address, finished := startTestSSH(t, target, journalCommand, `{"PRIORITY":"4","MESSAGE":"synthetic timeout"}`+"\n", 0)
			credential, err := fixture.login.credential(fixture.method)
			if err != nil {
				t.Fatal(err)
			}
			server := serverRecord{Name: "test", Address: address.IP.String(), Port: address.Port, User: "operator", AuthMethod: fixture.method,
				HostFingerprint: ssh.FingerprintSHA256(hostSigner.PublicKey()), credential: credential}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			summary, err := collectJournal(ctx, server)
			if err != nil || summary.Entries != 1 || summary.Categories["timeout"] != 1 {
				t.Fatalf("cannot collect host warnings: %+v (%v)", summary, err)
			}
			if err := <-finished; err != nil || !authenticated {
				t.Fatalf("unexpected SSH fixture result: %v", err)
			}
			authenticated = false
			address, finished = startTestSSH(t, target, journalCommand, "", 0)
			server.Port = address.Port
			server.HostFingerprint = ssh.FingerprintSHA256(privateSigner.PublicKey())
			if err := testSSH(ctx, server); err == nil || !strings.Contains(err.Error(), "指纹不匹配") {
				t.Fatalf("incorrect host fingerprint accepted: %v", err)
			}
			if <-finished == nil || authenticated {
				t.Fatal("authentication attempted before host verification")
			}
		})
	}
}

func TestConfirmedOperationStreamsBeforeSSHExit(t *testing.T) {
	useEphemeralKey(t)
	const password = "synthetic-operation-password"
	const command = "id -un"
	const username = "operation-user"
	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	sshConfig := &ssh.ServerConfig{PasswordCallback: func(metadata ssh.ConnMetadata, received []byte) (*ssh.Permissions, error) {
		if metadata.User() != username || string(received) != password {
			return nil, errors.New("unexpected SSH identity")
		}
		return nil, nil
	}}
	sshConfig.AddHostKey(hostSigner)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	continueCommand := make(chan struct{})
	address, finished := startTestSSHSession(t, sshConfig, command, func(channel ssh.Channel) error {
		if _, err := io.WriteString(channel, username+"\n"); err != nil {
			return err
		}
		if _, err := io.WriteString(channel.Stderr(), "still running\n"); err != nil {
			return err
		}
		select {
		case <-continueCommand:
			_, err := io.WriteString(channel, "last output\n")
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}, 0)
	directory := t.TempDir()
	app := localApplicationHandler(filepath.Join(directory, "audit.log"), filepath.Join(directory, "config.json"))
	post := func(path string, payload any) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		app.ServeHTTP(response, localAPIRequest(http.MethodPost, path, payload))
		return response
	}
	created := post("/api/servers", map[string]any{
		"server": serverRecord{Name: "test", Address: address.IP.String(), Port: address.Port, User: username,
			AuthMethod: "password", AccessMode: "operations", HostFingerprint: ssh.FingerprintSHA256(hostSigner.PublicKey())},
		"password": password,
	})
	var server serverRecord
	if created.Code != http.StatusCreated || json.Unmarshal(created.Body.Bytes(), &server) != nil || server.ID == "" {
		t.Fatalf("server registration failed: %d %s", created.Code, created.Body.String())
	}
	prepared := post("/api/servers/operation/prepare", serverOperationRequest{ServerID: server.ID, Command: command})
	var preview struct {
		ID      string `json:"operation_id"`
		User    string `json:"user"`
		Command string `json:"command"`
	}
	if prepared.Code != http.StatusOK || json.Unmarshal(prepared.Body.Bytes(), &preview) != nil || preview.ID == "" || preview.User != username || preview.Command != command {
		t.Fatalf("operation preview failed: %d %s", prepared.Code, prepared.Body.String())
	}
	web := httptest.NewServer(app)
	defer web.Close()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, web.URL+"/api/servers/operation/execute", strings.NewReader(`{"operation_id":"`+preview.ID+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "127.0.0.1:8318"
	request.Header.Set("Origin", "https://127.0.0.1:8318")
	request.Header.Set("Content-Type", "application/json")
	confirmed, err := web.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer confirmed.Body.Close()
	if confirmed.StatusCode != http.StatusOK || !strings.HasPrefix(confirmed.Header.Get("Content-Type"), "application/x-ndjson") {
		t.Fatalf("unexpected operation stream response: %s", confirmed.Status)
	}
	decoder := json.NewDecoder(confirmed.Body)
	readEvent := func() operationEvent {
		t.Helper()
		var event operationEvent
		if err := decoder.Decode(&event); err != nil {
			t.Fatalf("reading operation event: %v", err)
		}
		return event
	}
	if event := readEvent(); event.Type != "status" {
		t.Fatalf("expected start status, got %+v", event)
	}
	var stdout, stderr strings.Builder
	for stdout.Len() < len(username)+1 || stderr.Len() < len("still running\n") {
		event := readEvent()
		switch event.Type {
		case "stdout":
			stdout.Write(event.Data)
		case "stderr":
			stderr.Write(event.Data)
		default:
			t.Fatalf("SSH exited before both streams reached the client: %+v", event)
		}
	}
	if stdout.String() != username+"\n" || stderr.String() != "still running\n" {
		t.Fatalf("unexpected initial stdout/stderr: %q / %q", stdout.String(), stderr.String())
	}
	close(continueCommand)
	for {
		event := readEvent()
		if event.Type == "done" {
			break
		}
		if event.Type != "stdout" {
			t.Fatalf("unexpected final operation event: %+v", event)
		}
		stdout.Write(event.Data)
	}
	if stdout.String() != username+"\nlast output\n" {
		t.Fatalf("unexpected complete stdout: %q", stdout.String())
	}
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
}

func TestConfirmedOperationReportsRemoteFailure(t *testing.T) {
	useEphemeralKey(t)
	const password = "synthetic-operation-password"
	const command = "systemctl restart nginx.service"
	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	sshConfig := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
		return nil, nil
	}}
	sshConfig.AddHostKey(hostSigner)
	address, finished := startTestSSHSession(t, sshConfig, command, func(channel ssh.Channel) error {
		_, err := io.WriteString(channel.Stderr(), "permission denied\n")
		return err
	}, 1)
	credential, err := (sshLoginInput{Password: password}).credential("password")
	if err != nil {
		t.Fatal(err)
	}
	server := serverRecord{Name: "test", Address: address.IP.String(), Port: address.Port, User: "operator", AuthMethod: "password",
		AccessMode: "operations", HostFingerprint: ssh.FingerprintSHA256(hostSigner.PublicKey()), credential: credential}
	var stderr strings.Builder
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	err = executeOperation(ctx, server, serverOperation{Command: command}, io.Discard, &stderr, func(operationEvent) error { return nil })
	var exitErr *ssh.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitStatus() != 1 || stderr.String() != "permission denied\n" {
		t.Fatalf("expected remote permission failure, received %v", err)
	}
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
}

func startTestSSH(t *testing.T, config *ssh.ServerConfig, command, output string, exitStatus uint32) (*net.TCPAddr, <-chan error) {
	t.Helper()
	return startTestSSHSession(t, config, command, func(channel ssh.Channel) error {
		_, err := io.WriteString(channel, output)
		return err
	}, exitStatus)
}

func startTestSSHSession(t *testing.T, config *ssh.ServerConfig, command string, output func(ssh.Channel) error, exitStatus uint32) (*net.TCPAddr, <-chan error) {
	t.Helper()
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	finished := make(chan error, 1)
	go func() {
		finished <- serveTestSSH(listener, config, command, output, exitStatus)
	}()
	return listener.Addr().(*net.TCPAddr), finished
}

func serveTestSSH(listener *net.TCPListener, config *ssh.ServerConfig, command string, output func(ssh.Channel) error, exitStatus uint32) error {
	connection, err := listener.Accept()
	if err != nil {
		return err
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	server, channels, requests, err := ssh.NewServerConn(connection, config)
	if err != nil {
		return err
	}
	defer server.Close()
	go ssh.DiscardRequests(requests)
	channelRequest, ok := <-channels
	if !ok || channelRequest.ChannelType() != "session" {
		return errors.New("expected SSH session channel")
	}
	channel, channelRequests, err := channelRequest.Accept()
	if err != nil {
		return err
	}
	defer channel.Close()
	request, ok := <-channelRequests
	var payload struct{ Command string }
	if !ok || request.Type != "exec" || ssh.Unmarshal(request.Payload, &payload) != nil || payload.Command != command {
		return errors.New("unexpected SSH command")
	}
	if err := request.Reply(true, nil); err != nil {
		return err
	}
	if err := output(channel); err != nil {
		return err
	}
	_, err = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: exitStatus}))
	return err
}
