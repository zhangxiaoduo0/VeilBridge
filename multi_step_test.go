package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestSplitShellStatementsKeepsMultiLineSyntax(t *testing.T) {
	src := "apt-get install -y \\\n  nginx \\\n  redis\nps aux | grep nginx\ncat <<EOF > demo.txt\nhello\nEOF\n"
	statements, err := splitShellStatements(src)
	if err != nil {
		t.Fatal(err)
	}
	if len(statements) != 3 {
		t.Fatalf("expected 3 statements, got %d: %#v", len(statements), statements)
	}
	if !strings.Contains(statements[0].Text, "redis") || !strings.Contains(statements[0].Text, "\n") {
		t.Fatalf("continuation lines were split: %q", statements[0].Text)
	}
	if statements[1].Text != "ps aux | grep nginx" {
		t.Fatalf("pipeline changed: %q", statements[1].Text)
	}
	if !strings.HasSuffix(statements[2].Text, "\nEOF") {
		t.Fatalf("heredoc body lost: %q", statements[2].Text)
	}
}

func TestSplitShellStatementsRejectsOverlappingHeredoc(t *testing.T) {
	if _, err := splitShellStatements("cat <<EOF; printf next\nhello\nEOF\n"); err == nil {
		t.Fatal("heredoc must not consume part of a subsequent step")
	}
}

func TestStepWriterReportsStepsInOrder(t *testing.T) {
	var output bytes.Buffer
	var events []operationEvent
	writer := newStepWriter(&output, []shellStatement{{Text: "echo one"}, {Text: "echo two"}}, func(event operationEvent) error {
		events = append(events, event)
		return nil
	})
	for _, payload := range []string{"\x1e", "1\nfirst\n\x1e2", "\nsecond\n"} {
		if _, err := writer.Write([]byte(payload)); err != nil {
			t.Fatal(err)
		}
	}
	if output.String() != "first\nsecond\n" {
		t.Fatalf("markers leaked into output: %q", output.String())
	}
	if len(events) != 2 || events[0].Current != 1 || events[1].Current != 2 || events[1].Total != 2 {
		t.Fatalf("unexpected events: %#v", events)
	}
	if writer.current != 2 {
		t.Fatalf("expected current step 2, got %d", writer.current)
	}
}

func TestStepScriptWaitsAndStopsOnNonzeroExit(t *testing.T) {
	shell := os.Getenv("VEILBRIDGE_TEST_SHELL")
	if shell == "" {
		var err error
		shell, err = exec.LookPath("sh")
		if err != nil {
			t.Skip("no POSIX shell available")
		}
	}
	for _, failure := range []struct {
		command string
		code    int
	}{
		{"sh -c 'exit 28'", 28},
		{"false && printf 'SKIPPED\\n'", 1},
	} {
		t.Run(failure.command, func(t *testing.T) {
			source := "export VEILBRIDGE_PROBE=\"$(printf 'value with spaces')\"\n" +
				"false || true\n" +
				"cat <<EOF\n$VEILBRIDGE_PROBE\nEOF\n" +
				"{ printf 'previous-end\\n'; }\n" + failure.command + "\nprintf 'SHOULD_NOT_RUN\\n'"
			statements, err := splitShellStatements(source)
			if err != nil {
				t.Fatal(err)
			}
			var output, stderr bytes.Buffer
			writer := newStepWriter(&output, statements, func(event operationEvent) error {
				if event.Current == 5 && output.String() != "value with spaces\nprevious-end\n" {
					return errors.New("next step appeared before previous output")
				}
				return nil
			})
			command := exec.Command(shell, "-c", buildStepScript(statements))
			command.Stdout, command.Stderr = writer, &stderr
			err = command.Run()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != failure.code || writer.current != 5 || output.String() != "value with spaces\nprevious-end\n" {
				t.Fatalf("step=%d output=%q stderr=%q error=%v", writer.current, &output, &stderr, err)
			}
		})
	}
}
