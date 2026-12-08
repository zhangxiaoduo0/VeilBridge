package main

import (
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fixtureAuthLog = `Dec  8 01:02:03 fixture sshd[42]: Failed password for invalid user PRIVATE_USER from 192.0.2.10 port 5454 ssh2
Dec  8 01:02:04 fixture sshd-session[43]: Accepted publickey for PRIVATE_USER from 2001:db8::2 port 5455 ssh2: ED25519 SHA256:PRIVATE_KEY_FINGERPRINT
Dec  8 01:02:05 fixture sshd[44]: private non-authentication message
Dec  8 01:02:06 fixture sshd[45]: Failed password for other from 192.0.2.10 port 5456 ssh2
`

func TestAuthEvidenceFieldsExcludeRawData(t *testing.T) {
	fields := string(authEvidenceFields([]byte(fixtureAuthLog)))
	lines := strings.Split(strings.TrimSpace(fields), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected three authentication records, got %q", fields)
	}
	first, second, third := strings.Split(lines[0], "\t"), strings.Split(lines[1], "\t"), strings.Split(lines[2], "\t")
	if len(first) != 5 || len(second) != 5 || len(third) != 5 || first[3] != second[3] || first[3] == third[3] || first[4] != "192.0.2.10" || second[4] != "2001:db8::2" {
		t.Fatalf("unexpected fields: %q", fields)
	}
	for _, value := range []string{"PRIVATE_USER", "PRIVATE_KEY_FINGERPRINT", "fixture", "private non-authentication message"} {
		if strings.Contains(fields, value) {
			t.Fatalf("raw data in query workspace: %s", value)
		}
	}
}

func TestAuthEvidenceReadsReadableRotatedLogsAndReportsPermission(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "auth.log")
	if err := os.WriteFile(root, []byte(fixtureAuthLog), 0600); err != nil {
		t.Fatal(err)
	}
	rotated, err := os.Create(root + ".1.gz")
	if err != nil {
		t.Fatal(err)
	}
	compressor := gzip.NewWriter(rotated)
	if _, err := compressor.Write([]byte(fixtureAuthLog)); err != nil {
		t.Fatal(err)
	}
	if err := compressor.Close(); err != nil {
		t.Fatal(err)
	}
	if err := rotated.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root+".passwords", []byte("PRIVATE_UNRELATED"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root, root+".2"); err != nil {
		t.Fatal(err)
	}
	data, manifest, status := collectAuthEvidenceFrom(context.Background(), []string{root}, "/nonexistent/journalctl")
	if status != "ok" || len(manifest.Files) != 2 || strings.Count(string(data), "sshd[") != 6 || strings.Contains(string(data), "PRIVATE_UNRELATED") {
		t.Fatalf("unexpected snapshot: status=%s files=%v data=%q", status, manifest.Files, data)
	}
	if err := os.Chmod(root, 0000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(root, 0600)
	if err := os.Chmod(rotated.Name(), 0000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(rotated.Name(), 0600)
	_, manifest, status = collectAuthEvidenceFrom(context.Background(), []string{root}, "/nonexistent/journalctl")
	if status != "permission_denied" || len(manifest.Omitted) != 2 {
		t.Fatalf("permission failure treated as success: %s %+v", status, manifest)
	}
}

func TestEvidenceSandboxRunsPipelinesWithoutHostAccess(t *testing.T) {
	bwrap := os.Getenv("VEILBRIDGE_TEST_BWRAP")
	if bwrap == "" {
		t.Skip("set VEILBRIDGE_TEST_BWRAP to an absolute Bubblewrap path in a disposable Linux environment")
	}
	if !filepath.IsAbs(bwrap) || os.Geteuid() == 0 {
		t.Fatal("an absolute Bubblewrap path and non-root Linux user are required")
	}
	source := filepath.Join(t.TempDir(), "fixture-auth.log")
	if err := os.WriteFile(source, []byte(fixtureAuthLog), 0600); err != nil {
		t.Fatal(err)
	}
	script := `test ! -e "$HOST_TEST_SENTINEL" || exit 10
test ! -e 'SOURCE_PATH' || exit 11
test ! -e /etc/passwd && test ! -e /proc/self/fd && test ! -e /run/docker.sock || exit 12
if printf changed >> ssh_auth.tsv; then exit 13; fi
if (exec 8<>/dev/tcp/127.0.0.1/7); then exit 14; fi
grep Failed ssh_auth.tsv | awk -F '\t' '{print $NF}' | sort | uniq -c > /tmp/count
cat /tmp/count`
	t.Setenv("HOST_TEST_SENTINEL", source)
	script = strings.ReplaceAll(script, "SOURCE_PATH", source)
	output, code, truncated, err := runEvidenceSandbox(context.Background(), bwrap, authEvidenceFields([]byte(fixtureAuthLog)), authEvidenceManifest{}, script)
	if err != nil || code != 0 || truncated || !strings.Contains(output, "2 192.0.2.10") || strings.Contains(output, "PRIVATE_USER") {
		t.Fatalf("sandbox: output=%q code=%d truncated=%v err=%v", output, code, truncated, err)
	}
	contents, err := os.ReadFile(source)
	if err != nil || string(contents) != fixtureAuthLog {
		t.Fatalf("source was changed or removed: %v", err)
	}
	if _, _, _, err := runEvidenceSandbox(context.Background(), "/usr/bin/true", nil, authEvidenceManifest{}, "exit 0"); err == nil {
		t.Fatal("execution without a sandbox was reported as successful")
	}
}

func TestFail2banStatusOnlyUsesFixedArgumentsAndReturnsSafeFields(t *testing.T) {
	client := filepath.Join(t.TempDir(), "fail2ban-client")
	fixture := `#!/bin/sh
[ "$#" = 2 ] && [ "$1" = status ] && [ "$2" = sshd ] || exit 3
printf '%s\n' 'Status for the jail: sshd' 'Currently failed: 5' 'Total failed: 17' 'Currently banned: 1' 'Total banned: 3' 'File list: PRIVATE_PATH' 'Banned IP list: 192.0.2.10'
`
	if err := os.WriteFile(client, []byte(fixture), 0700); err != nil {
		t.Fatal(err)
	}
	result, status, partial := runFail2banStatus(context.Background(), client, "sshd")
	fields, ok := result.(map[string]any)
	if status != "ok" || partial || !ok || fields["currently_failed"] != uint64(5) || fields["total_banned"] != uint64(3) || len(fields) != 6 {
		t.Fatalf("unexpected Fail2ban report: %#v %s %v", result, status, partial)
	}
	if err := os.WriteFile(client, []byte("#!/bin/sh\necho 'Permission denied' >&2\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if data, status, _ := runFail2banStatus(context.Background(), client, "sshd"); status != "permission_denied" || data != nil {
		t.Fatalf("permission failure not distinguished: %#v %s", data, status)
	}
}
