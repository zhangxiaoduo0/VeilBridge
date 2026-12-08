package main

import (
	"errors"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

var commandNamePattern = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.+-]{0,63}$`)

var builtinBlockedCommands = []string{"rm", "rmdir", "unlink", "shred", "truncate", "wipefs", "dd", "mkfs", "fdisk", "sfdisk", "parted", "shutdown", "reboot", "poweroff", "halt"}

func literalWord(word *syntax.Word) (string, bool) {
	valid := true
	syntax.Walk(word, func(node syntax.Node) bool {
		switch node.(type) {
		case *syntax.ParamExp, *syntax.CmdSubst, *syntax.ArithmExp, *syntax.ProcSubst, *syntax.ExtGlob:
			valid = false
			return false
		}
		return true
	})
	if !valid {
		return "", false
	}
	value, err := expand.Literal(nil, word)
	return value, err == nil
}

func checkCommandBlacklist(command string, custom []string) error {
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err != nil {
		return errors.New("命令语法无效，无法检查黑名单")
	}
	blocked := make(map[string]bool, len(builtinBlockedCommands)+len(custom))
	for _, commands := range [][]string{builtinBlockedCommands, custom} {
		for _, name := range commands {
			blocked[name] = true
		}
	}
	var violation string
	syntax.Walk(file, func(node syntax.Node) bool {
		if violation != "" {
			return false
		}
		statement, ok := node.(*syntax.Stmt)
		if !ok {
			return true
		}
		call, ok := statement.Cmd.(*syntax.CallExpr)
		if !ok && statement.Cmd != nil {
			return true
		}
		if call == nil || len(call.Args) == 0 {
			if truncatesFile(statement.Redirs) {
				violation = "清空文件"
			}
			return violation == ""
		}
		words := make([]string, len(call.Args))
		known := make([]bool, len(call.Args))
		for i, word := range call.Args {
			words[i], known[i] = literalWord(word)
		}
		index := 0
		for index < len(words) {
			if !known[index] {
				violation = "无法静态识别命令名"
				return false
			}
			name := path.Base(words[index])
			if blocked[name] || strings.HasPrefix(name, "mkfs.") {
				violation = name
				return false
			}
			if name != "sudo" && name != "env" && name != "command" && name != "builtin" && name != "nohup" {
				break
			}
			index++
			for index < len(words) && known[index] && (strings.HasPrefix(words[index], "-") || strings.Contains(words[index], "=")) {
				option := words[index]
				index++
				if name == "sudo" && (option == "-u" || option == "-g" || option == "-h" || option == "-p") && index < len(words) {
					index++
				}
			}
		}
		if index >= len(words) {
			return true
		}
		name := path.Base(words[index])
		args := words[index+1:]
		if (name == "sh" || name == "bash" || name == "dash" || name == "zsh" || name == "eval") && len(args) > 0 {
			violation = name
			return false
		}
		for _, arg := range args {
			if ((name == "apt" || name == "apt-get" || name == "dnf" || name == "yum") && (arg == "purge" || arg == "remove" || arg == "autoremove")) ||
				(name == "docker" && (arg == "prune" || arg == "rm" || arg == "rmi")) || (name == "git" && (arg == "clean" || arg == "--hard")) ||
				(name == "find" && (arg == "-delete" || arg == "-exec" || arg == "-execdir")) || (name == "kill" && (arg == "-9" || arg == "-KILL")) ||
				(name == "systemctl" && (arg == "reboot" || arg == "halt" || arg == "poweroff" || arg == "kexec")) {
				violation = name + " " + arg
				return false
			}
		}
		if (name == ":" || name == "true" || (name == "cat" && len(args) == 1 && args[0] == "/dev/null") || (name == "printf" && len(args) == 1 && known[index+1] && args[0] == "")) && truncatesFile(statement.Redirs) {
			violation = "清空文件"
			return false
		}
		return true
	})
	if violation != "" {
		return fmt.Errorf("命令被黑名单拦截：%s", violation)
	}
	return nil
}

func truncatesFile(redirections []*syntax.Redirect) bool {
	for _, redirection := range redirections {
		if redirection.Op == syntax.RdrOut || redirection.Op == syntax.RdrClob || redirection.Op == syntax.RdrAll {
			if target, ok := literalWord(redirection.Word); !ok || target != "/dev/null" {
				return true
			}
		}
	}
	return false
}

func commandBlacklistHandler(store *configStore) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodGet {
			if !validAPIRequest(writer, request, false) {
				return
			}
			settings, err := store.load()
			if err != nil {
				http.Error(writer, "无法读取黑名单", http.StatusInternalServerError)
				return
			}
			writeJSON(writer, http.StatusOK, map[string]any{"builtins": builtinBlockedCommands, "commands": settings.BlockedCommands})
			return
		}
		if request.Method != http.MethodPost {
			http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !validAPIRequest(writer, request, true) {
			return
		}
		var input struct {
			Commands []string `json:"commands"`
		}
		if decodeAPIJSON(writer, request, &input) != nil || len(input.Commands) > 100 {
			http.Error(writer, "黑名单格式无效", http.StatusBadRequest)
			return
		}
		seen := make(map[string]bool)
		commands := make([]string, 0, len(input.Commands))
		for _, command := range input.Commands {
			command = strings.TrimSpace(command)
			if !commandNamePattern.MatchString(command) {
				http.Error(writer, "每行请输入一个命令名称", http.StatusBadRequest)
				return
			}
			if !seen[command] {
				commands = append(commands, command)
				seen[command] = true
			}
		}
		if err := store.change(func(settings *localConfig) error { settings.BlockedCommands = commands; return nil }); err != nil {
			http.Error(writer, "无法保存黑名单", http.StatusInternalServerError)
			return
		}
		writeJSON(writer, http.StatusOK, map[string]any{"builtins": builtinBlockedCommands, "commands": commands})
	}
}
