package main

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type sshLoginError string

func (err sshLoginError) Error() string { return string(err) }

// runtimeTrustedFingerprints 存储运行时首次信任的 SSH 主机指纹（TOFU 模式）
var runtimeTrustedFingerprints sync.Map

var fingerprintHostKeyAlgorithms = []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512}

type sshCredential struct {
	auth   ssh.AuthMethod
	secret storedCredential
}

type sshLoginInput struct {
	Password   string `json:"password,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
}

func fetchHostFingerprint(ctx context.Context, address string, port int) (string, error) {
	target := net.JoinHostPort(address, strconv.Itoa(port))
	connection, err := (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, "tcp", target)
	if err != nil {
		return "", sshLoginError("无法连接 SSH 地址，请检查主机、端口及网络")
	}
	defer connection.Close()
	stop := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if err := connection.SetDeadline(deadline); err != nil {
			return "", err
		}
	}
	var fingerprint string
	config := &ssh.ClientConfig{
		HostKeyAlgorithms: fingerprintHostKeyAlgorithms,
		User:              "veilbridge-fingerprint-probe",
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			fingerprint = ssh.FingerprintSHA256(key)
			return errors.New("host key captured")
		},
	}
	client, _, _, err := ssh.NewClientConn(connection, target, config)
	if client != nil {
		client.Close()
	}
	if fingerprint == "" {
		return "", sshLoginError("无法获取 SSH 主机指纹，请检查 SSH 服务及网络")
	}
	return fingerprint, nil
}

func (input sshLoginInput) credential(method string) (sshCredential, error) {
	switch method {
	case "password":
		if input.Password == "" || len(input.Password) > 4096 || input.PrivateKey != "" || input.Passphrase != "" {
			return sshCredential{}, sshLoginError("请输入 SSH 登录密码")
		}
		return sshCredential{auth: ssh.Password(input.Password), secret: storedCredential{Password: input.Password}}, nil
	case "key":
		if input.PrivateKey == "" || len(input.PrivateKey) > 24<<10 || len(input.Passphrase) > 4096 || input.Password != "" {
			return sshCredential{}, sshLoginError("请选择有效的 SSH 私钥文件")
		}
		key := []byte(input.PrivateKey)
		signer, err := ssh.ParsePrivateKey(key)
		var protected *ssh.PassphraseMissingError
		if errors.As(err, &protected) {
			if input.Passphrase == "" {
				return sshCredential{}, sshLoginError("此私钥需要口令")
			}
			signer, err = ssh.ParsePrivateKeyWithPassphrase(key, []byte(input.Passphrase))
		}
		if err != nil {
			return sshCredential{}, sshLoginError("无法读取此 SSH 私钥，请检查文件格式或私钥口令")
		}
		return sshCredential{auth: ssh.PublicKeys(signer), secret: storedCredential{PrivateKey: input.PrivateKey, Passphrase: input.Passphrase}}, nil
	default:
		return sshCredential{}, sshLoginError("请选择密码或私钥登录")
	}
}

func validHostFingerprint(value string) bool {
	encoded, ok := strings.CutPrefix(value, "SHA256:")
	if !ok {
		return false
	}
	digest, err := base64.RawStdEncoding.Strict().DecodeString(encoded)
	return err == nil && len(digest) == 32 && len(encoded) == 43
}

func sshHostVerification(fingerprint string) (ssh.HostKeyCallback, error) {
	if fingerprint != "" {
		return func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if ssh.FingerprintSHA256(key) != fingerprint {
				return sshLoginError("SSH 主机指纹不匹配，请通过可信渠道核对服务器指纹")
			}
			return nil
		}, nil
	}
	home, err := os.UserHomeDir()
	if err == nil {
		callback, err := knownhosts.New(filepath.Join(home, ".ssh", "known_hosts"))
		if err == nil {
			return func(host string, address net.Addr, key ssh.PublicKey) error {
				if err := callback(host, address, key); err != nil {
					return sshLoginError("SSH 主机密钥未通过核验，请核对本机 known_hosts 或登记时填写的主机指纹")
				}
				return nil
			}, nil
		}
	}
	// TOFU (Trust on First Use) 模式：首次连接时信任并记录指纹，后续连接验证指纹
	return func(host string, address net.Addr, key ssh.PublicKey) error {
		actual := ssh.FingerprintSHA256(key)
		hostKey := address.String()
		if stored, found := runtimeTrustedFingerprints.Load(hostKey); found {
			if stored.(string) != actual {
				return sshLoginError("SSH 主机指纹已变更，可能存在安全风险。请在服务器列表重新验证指纹")
			}
			return nil
		}
		// 首次连接，信任并记录指纹
		runtimeTrustedFingerprints.Store(hostKey, actual)
		return nil
	}, nil
}

func runCredentialSSH(ctx context.Context, server serverRecord, command string, stdin io.Reader, stdout, stderr io.Writer) error {
	return withCredentialSSH(ctx, server, func(client *ssh.Client) error {
		return runSSHSession(client, command, stdin, stdout, stderr)
	})
}

func runSSHSession(client *ssh.Client, command string, stdin io.Reader, stdout, stderr io.Writer) error {
	session, err := client.NewSession()
	if err != nil {
		return err
	}
	defer session.Close()
	session.Stdin, session.Stdout, session.Stderr = stdin, stdout, stderr
	return session.Run(command)
}

func withCredentialSSH(ctx context.Context, server serverRecord, use func(*ssh.Client) error) error {
	if server.credential.auth == nil {
		return sshLoginError("请在服务器列表点击“填写凭据”后重试")
	}
	verify, err := sshHostVerification(server.HostFingerprint)
	if err != nil {
		return err
	}
	address := net.JoinHostPort(server.Address, strconv.Itoa(server.Port))
	dialer := net.Dialer{Timeout: 8 * time.Second}
	connection, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return sshLoginError("无法连接 SSH 地址，请检查主机、端口及网络")
	}
	defer connection.Close()
	stop := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if err := connection.SetDeadline(deadline); err != nil {
			return err
		}
	}
	var hostErr error
	config := &ssh.ClientConfig{
		User: server.User,
		Auth: []ssh.AuthMethod{server.credential.auth},
		HostKeyCallback: func(host string, address net.Addr, key ssh.PublicKey) error {
			hostErr = verify(host, address, key)
			return hostErr
		},
	}
	if server.HostFingerprint != "" {
		config.HostKeyAlgorithms = fingerprintHostKeyAlgorithms
	}
	clientConn, channels, requests, err := ssh.NewClientConn(connection, address, config)
	if err != nil {
		if hostErr != nil {
			return hostErr
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return sshLoginError("SSH 握手或身份验证失败，请检查账户及登录凭据")
	}
	client := ssh.NewClient(clientConn, channels, requests)
	defer client.Close()
	err = use(client)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}
