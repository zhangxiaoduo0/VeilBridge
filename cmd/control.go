package cmd

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

var errLocalConfigUnavailable = errors.New("本地配置不可用；请核对配置路径和原系统账户。可先运行 veilbridgectl stop，再运行 veilbridgectl serve 查看原因")

type controlClient struct {
	*http.Client
	baseURL string
}

func newControlClient() controlClient {
	return controlClient{baseURL: LocalURL, Client: &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       time.Second,
	}}
}

func (client controlClient) ping(ctx context.Context) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, client.baseURL+"/api/health", nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	var health struct {
		Service string `json:"service"`
		Error   string `json:"error"`
	}
	if json.NewDecoder(io.LimitReader(response.Body, 1024)).Decode(&health) == nil && health.Service == "veilbridge" {
		if response.StatusCode == http.StatusOK && health.Error == "" {
			return nil
		}
		if response.StatusCode == http.StatusServiceUnavailable && health.Error == "config_unavailable" {
			return errLocalConfigUnavailable
		}
	}
	return fmt.Errorf("%s 未返回 VeilBridge 健康状态，请检查端口占用或旧版实例", client.baseURL)
}

func (client controlClient) shutdown(ctx context.Context) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, client.baseURL+"/api/shutdown", strings.NewReader("{}"))
	if err != nil {
		return err
	}
	request.Header.Set("Origin", client.baseURL)
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return fmt.Errorf("关闭请求返回 HTTP %d", response.StatusCode)
	}

	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := client.ping(ctx); errors.Is(err, connectionRefused) {
				return nil
			} else if err != nil && !errors.Is(err, errLocalConfigUnavailable) {
				return err
			}
		}
	}
}

func startLocalApplication(ctx context.Context, configPath, auditPath string) error {
	client := newControlClient()
	if err := client.ping(ctx); err == nil {
		if configPath != "" || auditPath != "" {
			return errors.New("VeilBridge 已在运行；请先停止，再以指定路径启动")
		}
		return nil
	} else if !errors.Is(err, connectionRefused) {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	args := []string{"serve"}
	if configPath != "" {
		args = append(args, "--config", configPath)
	}
	if auditPath != "" {
		args = append(args, "--audit", auditPath)
	}
	process := exec.Command(executable, args...)
	detachProcess(process)
	if err := process.Start(); err != nil {
		return err
	}
	exited := make(chan error, 1)
	go func() { exited <- process.Wait() }()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("VeilBridge 未及时就绪：%w", ctx.Err())
		case err := <-exited:
			if client.ping(ctx) == nil {
				return nil
			}
			if err == nil {
				return errors.New("VeilBridge 在就绪前退出，请运行 veilbridgectl serve 查看详情")
			}
			return fmt.Errorf("VeilBridge 启动失败，请运行 veilbridgectl serve 查看详情：%w", err)
		case <-ticker.C:
			if err := client.ping(ctx); err == nil {
				return nil
			} else if !errors.Is(err, connectionRefused) {
				var networkError net.Error
				if !errors.As(err, &networkError) || !networkError.Timeout() {
					return err
				}
			}
		}
	}
}
