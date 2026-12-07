package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestAgentMagpieSyntheticSmoke(t *testing.T) {
	model := os.Getenv("VEILBRIDGE_SMOKE_MAGPIE_MODEL")
	if model == "" {
		t.Skip("set VEILBRIDGE_SMOKE_MAGPIE_MODEL to use the live loopback Magpie gateway")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	var output strings.Builder
	var scopes []string
	err := runDiagnosticAgent(ctx, defaultMagpieGateway, model, "这是纯合成兼容性测试。先用工具读取 resources；拿到结果后再读取 warnings。两个结果都返回后，在结论中逐字提供其中的两个虚构编号。", nil, serverRecord{}, func(_ context.Context, _ serverRecord, scope string) (string, error) {
		scopes = append(scopes, scope)
		switch scope {
		case "resources":
			return `{"fixture_only":"VB-RESOURCE-73913"}`, nil
		case "warnings":
			return `{"fixture_only":"VB-WARNING-92736"}`, nil
		default:
			return "", fmt.Errorf("unexpected scope: %s", scope)
		}
	}, func(kind, text string) error {
		if kind == "delta" {
			output.WriteString(text)
		}
		return nil
	})
	if err != nil || strings.Join(scopes, ",") != "resources,warnings" || !strings.Contains(output.String(), "VB-RESOURCE-73913") || !strings.Contains(output.String(), "VB-WARNING-92736") {
		t.Fatalf("synthetic smoke failed: %v scopes=%v output=%s", err, scopes, output.String())
	}
}
