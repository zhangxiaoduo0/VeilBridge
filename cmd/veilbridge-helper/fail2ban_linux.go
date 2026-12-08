package main

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var fail2banCounters = regexp.MustCompile(`(?m)^.*?\b(Currently failed|Total failed|Currently banned|Total banned):[ \t]+([0-9]+)[ \t]*$`)

func readFail2banStatus(ctx context.Context, jail string) (any, string, bool) {
	binary, err := executable("fail2ban-client")
	if err != nil {
		return nil, "not_detected", false
	}
	return runFail2banStatus(ctx, binary, jail)
}

func runFail2banStatus(parent context.Context, binary, jail string) (any, string, bool) {
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	args := []string{"status"}
	if jail != "" {
		args = append(args, jail)
	}
	command := exec.CommandContext(ctx, binary, args...)
	command.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/usr/sbin:/bin:/sbin"}
	command.WaitDelay = time.Second
	var output boundedOutput
	command.Stdout, command.Stderr = &output, &output
	err := command.Run()
	text := strings.ToLower(output.buffer.String())
	if errors.Is(err, os.ErrPermission) || (err != nil && strings.Contains(text, "permission denied")) {
		return nil, "permission_denied", false
	}
	if err != nil && !output.truncated {
		reason := "无法查询 Fail2ban；可能未运行、套接字不可访问或 jail 不存在"
		if strings.Contains(text, "does not exist") || strings.Contains(text, "unknown jail") {
			reason = "指定的 Fail2ban jail 不存在"
		}
		return map[string]string{"reason": reason}, "unavailable", false
	}
	data := parseFail2banStatus(output.buffer.String(), jail)
	if len(data) <= 1 {
		return nil, "unavailable", true
	}
	return data, "ok", output.truncated
}

func parseFail2banStatus(text, jail string) map[string]any {
	data := map[string]any{"jail": jail}
	for _, match := range fail2banCounters.FindAllStringSubmatch(text, -1) {
		if value, err := strconv.ParseUint(match[2], 10, 64); err == nil {
			data[strings.ReplaceAll(strings.ToLower(match[1]), " ", "_")] = value
		}
	}
	for _, line := range strings.Split(text, "\n") {
		switch {
		case strings.Contains(line, "Jail list:"):
			_, names, _ := strings.Cut(line, "Jail list:")
			var jails []string
			for _, name := range strings.Split(names, ",") {
				name = strings.TrimSpace(name)
				if name != "" && len(name) <= 64 && !strings.ContainsAny(name, "\x00\r\n\t ") {
					jails = append(jails, name)
				}
			}
			data["jails"] = jails
		case strings.Contains(line, "Banned IP list:"):
			_, addresses, _ := strings.Cut(line, "Banned IP list:")
			var banned []string
			for _, address := range strings.Fields(addresses) {
				if parsed, err := netip.ParseAddr(address); err == nil {
					banned = append(banned, parsed.String())
				}
			}
			data["banned_ips"] = banned[:min(len(banned), 50)]
			if len(banned) > 50 {
				data["banned_ips_truncated"] = true
			}
		}
	}
	return data
}
