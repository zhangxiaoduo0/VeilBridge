package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/moby/moby/client"
)

func TestDockerReadOnlyCollector(t *testing.T) {
	var mutation atomic.Bool
	socket := filepath.Join(t.TempDir(), "engine.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	engine := &http.Server{Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet && request.Method != http.MethodHead {
			mutation.Store(true)
			http.Error(writer, "unexpected write", http.StatusForbidden)
			return
		}
		if request.URL.Path == "/_ping" {
			writer.Header().Set("API-Version", "1.51")
			_, _ = io.WriteString(writer, "OK")
			return
		}
		endpoint := strings.TrimPrefix(request.URL.Path, "/v1.51")
		writer.Header().Set("Content-Type", "application/json")
		switch endpoint {
		case "/networks":
			fmt.Fprint(writer, `[{"Id":"active","Name":"active","Scope":"local","Driver":"bridge"},{"Id":"spare","Name":"spare","Scope":"local","Driver":"bridge"},{"Id":"stopped","Name":"stopped","Scope":"local","Driver":"bridge"},{"Id":"deployment","Name":"deployment","Scope":"local","Driver":"bridge","Labels":{"com.docker.compose.project":"app"}},{"Id":"overlay","Name":"overlay","Scope":"swarm","Driver":"overlay"}]`)
		case "/networks/active":
			fmt.Fprint(writer, `{"Containers":{"running":{"Name":"app"}}}`)
		case "/networks/spare", "/networks/stopped", "/networks/deployment", "/networks/overlay":
			fmt.Fprint(writer, `{"Containers":{}}`)
		case "/containers/json":
			fmt.Fprint(writer, `[{"Id":"running","Names":["/app"],"State":"running","NetworkSettings":{"Networks":{"active":{"NetworkID":"active"}}}},{"Id":"old","Names":["/stopped-app"],"State":"exited","NetworkSettings":{"Networks":{"stopped":{"NetworkID":"stopped"}}}}]`)
		case "/containers/running/json":
			fmt.Fprint(writer, `{"SizeRw":400,"Config":{"Env":["SECRET=should-not-leave-host"]}}`)
		case "/containers/old/json":
			fmt.Fprint(writer, `{"Config":{"Env":["SECRET=should-not-leave-host"]}}`)
		case "/containers/running/stats":
			if request.URL.Query().Get("stream") != "false" || request.URL.Query().Has("one-shot") {
				t.Error("stats must return two samples without streaming")
			}
			fmt.Fprint(writer, `{"read":"2026-12-07T00:00:01Z","preread":"2026-12-07T00:00:00Z","cpu_stats":{"cpu_usage":{"total_usage":200},"system_cpu_usage":1000,"online_cpus":2},"precpu_stats":{"cpu_usage":{"total_usage":100},"system_cpu_usage":500},"memory_stats":{"usage":2000,"limit":4000,"stats":{"inactive_file":500}},"networks":{"eth0":{"rx_bytes":10,"tx_bytes":20}},"blkio_stats":{"io_service_bytes_recursive":[{"op":"Read","value":30},{"op":"Write","value":40}]}}`)
		case "/system/df":
			fmt.Fprint(writer, `{"LayersSize":800,"Images":[{"Id":"sha256:unused","Size":500,"SharedSize":200,"Containers":0}],"Containers":[{"Id":"old","Names":["/stopped-app"],"State":"exited","SizeRw":100}],"BuildCache":[{"ID":"cache-item","Size":200}],"Volumes":[{"Name":"data","UsageData":{"Size":1000,"RefCount":0}},{"Name":"unknown","UsageData":{"Size":-1,"RefCount":-1}}]}`)
		case "/info":
			fmt.Fprint(writer, `{"DockerRootDir":"/var/lib/docker","LoggingDriver":"json-file"}`)
		default:
			t.Errorf("unexpected Engine endpoint %s", request.URL.Path)
			http.NotFound(writer, request)
		}
	})}
	go engine.Serve(listener)
	t.Cleanup(func() { _ = engine.Close() })
	docker, err := newDiagnosticDockerClient("unix://" + socket)
	if err != nil {
		t.Fatal(err)
	}
	defer docker.Close()
	ctx := context.Background()
	for _, fixture := range []struct {
		name    string
		collect func(context.Context, *client.Client) (any, bool, error)
		want    []string
		absent  []string
		partial bool
	}{
		{"networks", dockerNetworks, []string{`"name":"active"`, `"usage":"active"`, `"usage":"unused_candidate"`, `"other_references":["stopped-app"]`, `"scope":"swarm","usage":"retain"`}, nil, false},
		{"resources", dockerResources, []string{`"cpu_percent":40`, `"memory_working_set_bytes":1500`, `"memory_limit_bytes":4000`, `"writable_layer_bytes":400`, `"network_rx_bytes":10`, `"block_write_bytes":40`}, []string{`"writable_layer_bytes":0`, "should-not-leave-host"}, true},
		{"storage", dockerStorage, []string{`"engine_reclaimable_bytes":300`, `"top_unused_build_cache":[{"name":"cache-item","bytes":200}]`, `"volumes_with_unknown_usage_or_references":1`, `"unmeasured_current_log_files":1`}, []string{"should-not-leave-host", `"volumes":{"count":2,"active":0,"used_bytes"`}, true},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			data, partial, err := fixture.collect(ctx, docker)
			if err != nil || partial != fixture.partial {
				t.Fatalf("partial=%t, error=%v", partial, err)
			}
			encoded, err := json.Marshal(data)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range fixture.want {
				if !strings.Contains(string(encoded), want) {
					t.Errorf("missing %s in %s", want, encoded)
				}
			}
			for _, absent := range fixture.absent {
				if strings.Contains(string(encoded), absent) {
					t.Errorf("unexpected field %s in %s", absent, encoded)
				}
			}
		})
	}
	if _, err := docker.ContainerStop(ctx, "running", client.ContainerStopOptions{}); err == nil || mutation.Load() {
		t.Fatal("Docker mutation reached the Engine")
	}
	request, _ := http.NewRequest(http.MethodGet, "http://docker/v1.51/containers/running/archive", nil)
	if allowDiagnosticDockerRequest(request) == nil {
		t.Fatal("non-diagnostic read reached the Engine")
	}
}
