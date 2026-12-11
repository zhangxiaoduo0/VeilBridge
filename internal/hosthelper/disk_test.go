package hosthelper

import (
	"strings"
	"testing"
)

func TestDiskRequestRequiresTypedReadOnlyArguments(t *testing.T) {
	for _, test := range []struct {
		query   DiskQuery
		allowed bool
	}{
		{DiskQuery{Action: "filesystem", Path: "/"}, true},
		{DiskQuery{Action: "usage", Path: "/opt/app data"}, true},
		{DiskQuery{Action: "files", Path: "/data1/exports", OlderDays: 60, MinMiB: 1}, true},
		{DiskQuery{Action: "open_deleted", Path: "/"}, true},
		{DiskQuery{Action: "process_tree", PID: 6912}, true},
		{DiskQuery{Action: "script_indicators", Path: "/mnt/queue.sh"}, true},
		{DiskQuery{Action: "log_activity"}, true},
		{DiskQuery{Action: "references", Path: "/data1/app"}, true},
		{DiskQuery{Action: "usage", Path: "-exec"}, false},
		{DiskQuery{Action: "usage", Path: "/home/../../etc"}, false},
		{DiskQuery{Action: "usage", Path: "/proc/1/root"}, false},
		{DiskQuery{Action: "usage", Path: "/var\nlog"}, false},
		{DiskQuery{Action: "usage", Path: "/", PID: 1}, false},
		{DiskQuery{Action: "files", Path: "/", OlderDays: -1}, false},
		{DiskQuery{Action: "script_indicators", Path: "/etc/shadow"}, false},
		{DiskQuery{Action: "log_activity", Path: "/etc/shadow"}, false},
		{DiskQuery{Action: "process_tree", PID: 0}, false},
		{DiskQuery{Action: "shell", Path: "/"}, false},
	} {
		if got := (Request{Kind: "disk_evidence", Disk: &test.query}).Valid(); got != test.allowed {
			t.Errorf("%+v: got %t want %t", test.query, got, test.allowed)
		}
	}
	query := DiskQuery{Action: "usage", Path: "/"}
	for _, invalid := range []Request{
		{Kind: "storage", Disk: &query}, {Kind: "host_query", Disk: &query, Script: "id"},
		{Kind: "disk_evidence", Disk: &query, Script: "id"}, {Kind: "disk_evidence"},
	} {
		if invalid.Valid() {
			t.Errorf("invalid cross-tool request accepted: %+v", invalid)
		}
	}
	var request Request
	if Decode(strings.NewReader(`{"kind":"disk_evidence","disk":{"action":"usage","path":"/"},"disk_sudo":true}`), &request) == nil {
		t.Fatal("privilege override accepted")
	}
}
