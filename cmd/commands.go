package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cli/browser"
	"github.com/spf13/cobra"
)

const (
	LocalAddress = "127.0.0.1:8318"
	LocalURL     = "https://" + LocalAddress
)

func Execute(ctx context.Context, serve func(context.Context, string, string) error) error {
	cobra.MousetrapHelpText = ""
	root := &cobra.Command{
		Use:          "veilbridge",
		Short:        "VeilBridge 本地界面与控制命令",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(command *cobra.Command, _ []string) error {
			return serve(command.Context(), "", "")
		},
	}
	if IsController() {
		root.Use = "veilbridgectl"
		root.RunE = func(command *cobra.Command, _ []string) error { return command.Help() }
	}
	root.CompletionOptions.DisableDefaultCmd = true
	root.AddCommand(
		withServerPaths("serve", "在前台运行 VeilBridge", func(command *cobra.Command, configPath, auditPath string) error {
			return serve(command.Context(), configPath, auditPath)
		}),
		withServerPaths("start", "在后台启动 VeilBridge", launchLocalApplication(false)),
		withServerPaths("open", "启动并打开 VeilBridge 界面", launchLocalApplication(true)),
		&cobra.Command{
			Use:   "status",
			Short: "查询本机 VeilBridge 的运行状态",
			Args:  cobra.NoArgs,
			RunE: func(command *cobra.Command, _ []string) error {
				if err := newControlClient().ping(command.Context()); errors.Is(err, connectionRefused) {
					return errors.New("VeilBridge 未运行")
				} else if err != nil {
					return err
				}
				command.Println("VeilBridge 正在运行：" + LocalURL)
				return nil
			},
		},
		&cobra.Command{
			Use:   "stop",
			Short: "停止本机 VeilBridge",
			Args:  cobra.NoArgs,
			RunE: func(command *cobra.Command, _ []string) error {
				ctx, cancel := context.WithTimeout(command.Context(), 12*time.Second)
				defer cancel()
				client := newControlClient()
				if err := client.ping(ctx); errors.Is(err, connectionRefused) {
					command.Println("VeilBridge 未运行")
					return nil
				} else if err != nil && !errors.Is(err, errLocalConfigUnavailable) {
					return err
				}
				if err := client.shutdown(ctx); err != nil {
					return fmt.Errorf("无法停止 VeilBridge：%w", err)
				}
				command.Println("VeilBridge 已停止监听：" + LocalURL)
				return nil
			},
		},
	)
	return root.ExecuteContext(ctx)
}

func IsController() bool {
	return strings.TrimSuffix(strings.ToLower(filepath.Base(os.Args[0])), ".exe") == "veilbridgectl"
}

func withServerPaths(name, description string, run func(*cobra.Command, string, string) error) *cobra.Command {
	var configPath, auditPath string
	command := &cobra.Command{
		Use:   name,
		Short: description,
		Args:  cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			return run(command, configPath, auditPath)
		},
	}
	command.Flags().StringVar(&configPath, "config", "", "指定本地配置文件")
	command.Flags().StringVar(&auditPath, "audit", "", "指定 Cover 审计日志文件")
	return command
}

func launchLocalApplication(openBrowser bool) func(*cobra.Command, string, string) error {
	return func(command *cobra.Command, configPath, auditPath string) error {
		ctx, cancel := context.WithTimeout(command.Context(), 10*time.Second)
		defer cancel()
		if err := startLocalApplication(ctx, configPath, auditPath); err != nil {
			return err
		}
		command.Println("VeilBridge 正在运行：" + LocalURL)
		if openBrowser {
			return browser.OpenURL(LocalURL + "/")
		}
		return nil
	}
}
