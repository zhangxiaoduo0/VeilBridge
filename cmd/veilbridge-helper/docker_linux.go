package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

const maxDockerRows = 100

var dockerAPIPrefix = regexp.MustCompile(`^/v[0-9]+\.[0-9]+/`)

func dockerDiagnostics(ctx context.Context, kind string) (any, string, bool) {
	socket, status := dockerSocket()
	if status != "ok" {
		return nil, status, false
	}
	engine, err := newDiagnosticDockerClient("unix://" + socket)
	if err != nil {
		return nil, "unavailable", false
	}
	defer engine.Close()
	if _, err := engine.Ping(ctx, client.PingOptions{NegotiateAPIVersion: true}); err != nil {
		return nil, dockerFailureStatus(err), false
	}
	var data any
	var partial bool
	switch kind {
	case "docker_networks":
		data, partial, err = dockerNetworks(ctx, engine)
	case "docker_resources":
		data, partial, err = dockerResources(ctx, engine)
	case "docker_storage":
		data, partial, err = dockerStorage(ctx, engine)
	}
	if err != nil {
		return nil, dockerFailureStatus(err), false
	}
	return data, "ok", partial
}

func dockerFailureStatus(err error) string {
	if errors.Is(err, os.ErrPermission) || errdefs.IsPermissionDenied(err) || errdefs.IsUnauthorized(err) || strings.Contains(strings.ToLower(err.Error()), "permission denied") {
		return "permission_denied"
	}
	return "unavailable"
}

func newDiagnosticDockerClient(endpoint string) (*client.Client, error) {
	return client.New(client.WithHTTPClient(&http.Client{Transport: &http.Transport{}, CheckRedirect: client.CheckRedirect}),
		client.WithHost(endpoint), client.WithScheme("http"), client.WithTimeout(22*time.Second), client.WithHTTPRequestHook(allowDiagnosticDockerRequest))
}

func allowDiagnosticDockerRequest(request *http.Request) error {
	endpoint := dockerAPIPrefix.ReplaceAllString(request.URL.Path, "/")
	if endpoint == "/_ping" && (request.Method == http.MethodHead || request.Method == http.MethodGet) {
		return nil
	}
	if request.Method == http.MethodGet && path.Clean(endpoint) == endpoint {
		switch endpoint {
		case "/networks", "/containers/json", "/system/df", "/info":
			return nil
		}
		parts := strings.Split(strings.TrimPrefix(endpoint, "/"), "/")
		if (len(parts) == 2 && parts[0] == "networks") || (len(parts) == 3 && parts[0] == "containers" && (parts[2] == "stats" || parts[2] == "json")) {
			return nil
		}
	}
	return errors.New("Docker diagnostic endpoint is not allowed")
}

func dockerSocket() (string, string) {
	candidates := []string{"/run/user/" + strconv.Itoa(os.Geteuid()) + "/docker.sock", "/var/run/docker.sock"}
	for _, socket := range candidates {
		info, err := os.Stat(socket)
		switch {
		case errors.Is(err, os.ErrNotExist):
			continue
		case errors.Is(err, os.ErrPermission):
			return "", "permission_denied"
		case err != nil || info.Mode()&os.ModeSocket == 0:
			return "", "unavailable"
		default:
			return socket, "ok"
		}
	}
	return "", "not_detected"
}

func dockerName(name string) string {
	chars := []rune(strings.TrimLeft(name, "/"))
	return strings.Map(func(char rune) rune {
		if unicode.IsControl(char) {
			return -1
		}
		return char
	}, string(chars[:min(len(chars), 96)]))
}

func containerName(item container.Summary) string {
	if len(item.Names) == 0 {
		return dockerName(item.ID[:min(len(item.ID), 12)])
	}
	return dockerName(item.Names[0])
}

type networkUsage struct {
	Name           string   `json:"name"`
	Driver         string   `json:"driver"`
	Scope          string   `json:"scope"`
	Usage          string   `json:"usage"`
	Endpoints      int      `json:"endpoint_count"`
	RunningCount   int      `json:"running_count"`
	ReferenceCount int      `json:"other_reference_count"`
	Running        []string `json:"running_containers,omitempty"`
	Referenced     []string `json:"other_references,omitempty"`
}

func dockerNetworks(ctx context.Context, engine *client.Client) (any, bool, error) {
	listed, err := engine.NetworkList(ctx, client.NetworkListOptions{})
	if err != nil {
		return nil, false, err
	}
	containers, err := engine.ContainerList(ctx, client.ContainerListOptions{All: true})
	if err != nil {
		return nil, false, err
	}
	sort.Slice(listed.Items, func(left, right int) bool { return listed.Items[left].Name < listed.Items[right].Name })
	total := len(listed.Items)
	rows := make([]networkUsage, 0, min(total, maxDockerRows))
	partial := total > maxDockerRows
	namesBudget := 60
	for _, item := range listed.Items[:min(total, maxDockerRows)] {
		if ctx.Err() != nil {
			partial = true
			break
		}
		row := networkUsage{Name: dockerName(item.Name), Driver: dockerName(item.Driver), Scope: dockerName(item.Scope), Endpoints: -1}
		for _, current := range containers.Items {
			var attached bool
			if current.NetworkSettings != nil {
				endpoint, exists := current.NetworkSettings.Networks[item.Name]
				attached = exists && (endpoint == nil || endpoint.NetworkID == "" || endpoint.NetworkID == item.ID)
			}
			configuredMode := current.HostConfig.NetworkMode == item.Name || (item.ID != "" && current.HostConfig.NetworkMode == item.ID)
			if !attached && !configuredMode {
				continue
			}
			if attached && (current.State == container.StateRunning || current.State == container.StatePaused || current.State == container.StateRestarting) {
				row.RunningCount++
				if len(row.Running) < 12 && namesBudget > 0 {
					row.Running = append(row.Running, containerName(current))
					namesBudget--
				}
			} else {
				row.ReferenceCount++
				if len(row.Referenced) < 12 && namesBudget > 0 {
					row.Referenced = append(row.Referenced, containerName(current))
					namesBudget--
				}
			}
		}
		inspectCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		inspected, err := engine.NetworkInspect(inspectCtx, item.ID, client.NetworkInspectOptions{})
		cancel()
		if err == nil {
			row.Endpoints = len(inspected.Network.Containers)
		} else {
			partial = true
		}
		switch {
		case row.RunningCount != 0:
			row.Usage = "active"
		case row.Endpoints > 0 || row.ReferenceCount != 0 || item.Scope != "local" || item.Name == "bridge" || item.Name == "host" || item.Name == "none" || item.Labels["com.docker.compose.project"] != "":
			row.Usage = "retain"
		case row.Endpoints == 0:
			row.Usage = "unused_candidate"
		default:
			row.Usage = "unknown"
		}
		partial = partial || row.RunningCount > len(row.Running) || row.ReferenceCount > len(row.Referenced)
		sort.Strings(row.Running)
		sort.Strings(row.Referenced)
		rows = append(rows, row)
	}
	return map[string]any{"total_networks": total, "networks": rows}, partial, nil
}

type containerUsage struct {
	Name         string   `json:"name"`
	State        string   `json:"state"`
	Writable     *int64   `json:"writable_layer_bytes,omitempty"`
	CPU          *float64 `json:"cpu_percent,omitempty"`
	Memory       *uint64  `json:"memory_working_set_bytes,omitempty"`
	MemoryLimit  *uint64  `json:"memory_limit_bytes,omitempty"`
	NetworkRX    *uint64  `json:"network_rx_bytes,omitempty"`
	NetworkTX    *uint64  `json:"network_tx_bytes,omitempty"`
	BlockRead    *uint64  `json:"block_read_bytes,omitempty"`
	BlockWrite   *uint64  `json:"block_write_bytes,omitempty"`
	StatsPresent bool     `json:"live_stats"`
}

func dockerResources(ctx context.Context, engine *client.Client) (any, bool, error) {
	listed, err := engine.ContainerList(ctx, client.ContainerListOptions{All: true})
	if err != nil {
		return nil, false, err
	}
	sort.Slice(listed.Items, func(left, right int) bool {
		return containerName(listed.Items[left]) < containerName(listed.Items[right])
	})
	total := len(listed.Items)
	rows := make([]containerUsage, min(total, maxDockerRows))
	var group sync.WaitGroup
	workers := make(chan struct{}, 6)
	for index, item := range listed.Items[:len(rows)] {
		row := &rows[index]
		row.Name, row.State = containerName(item), string(item.State)
		group.Go(func() {
			select {
			case workers <- struct{}{}:
				defer func() { <-workers }()
			case <-ctx.Done():
				return
			}
			sampleCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()
			info, err := engine.ContainerInspect(sampleCtx, item.ID, client.ContainerInspectOptions{Size: true})
			if err == nil && info.Container.SizeRw != nil && *info.Container.SizeRw >= 0 {
				row.Writable = info.Container.SizeRw
			}
			if item.State != container.StateRunning {
				return
			}
			result, err := engine.ContainerStats(sampleCtx, item.ID, client.ContainerStatsOptions{IncludePreviousSample: true})
			if err != nil {
				return
			}
			defer result.Body.Close()
			var sample container.StatsResponse
			if json.NewDecoder(io.LimitReader(result.Body, 1<<20)).Decode(&sample) == nil && validDockerSample(sample) {
				row.applyStats(sample)
			}
		})
	}
	group.Wait()
	partial := len(rows) < total
	for _, row := range rows {
		partial = partial || row.Writable == nil || (row.State == string(container.StateRunning) && (!row.StatsPresent || row.CPU == nil || row.Memory == nil))
	}
	return map[string]any{"total_containers": total, "containers": rows}, partial, nil
}

func validDockerSample(sample container.StatsResponse) bool {
	return !sample.Read.IsZero() && (sample.MemoryStats.Limit > 0 || sample.CPUStats.SystemUsage > 0 || len(sample.Networks) > 0)
}

func (row *containerUsage) applyStats(sample container.StatsResponse) {
	row.StatsPresent = true
	current, previous := sample.CPUStats, sample.PreCPUStats
	cpus := int(current.OnlineCPUs)
	if cpus == 0 {
		cpus = len(current.CPUUsage.PercpuUsage)
	}
	if cpus > 0 && !sample.PreRead.IsZero() && current.SystemUsage > previous.SystemUsage && current.CPUUsage.TotalUsage >= previous.CPUUsage.TotalUsage {
		percent := float64(current.CPUUsage.TotalUsage-previous.CPUUsage.TotalUsage) / float64(current.SystemUsage-previous.SystemUsage) * float64(cpus) * 100
		row.CPU = &percent
	}
	if sample.MemoryStats.Limit > 0 {
		usage := sample.MemoryStats.Usage
		inactive, exists := sample.MemoryStats.Stats["total_inactive_file"]
		if !exists {
			inactive = sample.MemoryStats.Stats["inactive_file"]
		}
		if inactive <= usage {
			usage -= inactive
		}
		row.Memory, row.MemoryLimit = &usage, &sample.MemoryStats.Limit
	}
	if len(sample.Networks) > 0 {
		var receive, transmit uint64
		for _, item := range sample.Networks {
			receive += item.RxBytes
			transmit += item.TxBytes
		}
		row.NetworkRX, row.NetworkTX = &receive, &transmit
	}
	if sample.BlkioStats.IoServiceBytesRecursive != nil {
		var read, write uint64
		for _, item := range sample.BlkioStats.IoServiceBytesRecursive {
			switch strings.ToLower(item.Op) {
			case "read":
				read += item.Value
			case "write":
				write += item.Value
			}
		}
		row.BlockRead, row.BlockWrite = &read, &write
	}
}

type diskCategory struct {
	Total       int64  `json:"count"`
	Active      int64  `json:"active"`
	Used        *int64 `json:"used_bytes,omitempty"`
	Reclaimable *int64 `json:"engine_reclaimable_bytes,omitempty"`
}

func makeDiskCategory(total, active, used, reclaimable int64, incomplete bool) diskCategory {
	result := diskCategory{Total: total, Active: active}
	if used >= 0 && !incomplete {
		result.Used = &used
	}
	if reclaimable >= 0 && !incomplete {
		result.Reclaimable = &reclaimable
	}
	return result
}

type diskCandidate struct {
	Name  string `json:"name"`
	Bytes int64  `json:"bytes"`
}

func topDiskItems(items []diskCandidate) []diskCandidate {
	sort.Slice(items, func(left, right int) bool { return items[left].Bytes > items[right].Bytes })
	return items[:min(len(items), 12)]
}

func dockerStorage(ctx context.Context, engine *client.Client) (any, bool, error) {
	usage, err := engine.DiskUsage(ctx, client.DiskUsageOptions{Containers: true, Images: true, BuildCache: true, Volumes: true, Verbose: true})
	if err != nil {
		return nil, false, err
	}
	images, containers, cache, volumes := usage.Images, usage.Containers, usage.BuildCache, usage.Volumes
	var oldImages, stoppedContainers, oldCache, unreferencedVolumes, logs []diskCandidate
	unknownVolumes, unknownLogs := 0, 0
	var logsBytes int64
	for _, image := range images.Items {
		if image.Containers == 0 && image.Size > 0 && image.SharedSize >= 0 && image.Size >= image.SharedSize {
			name := image.ID[:min(len(image.ID), 19)]
			if len(image.RepoTags) > 0 {
				name = image.RepoTags[0]
			}
			oldImages = append(oldImages, diskCandidate{dockerName(name), image.Size - image.SharedSize})
		}
	}
	for _, item := range cache.Items {
		if !item.InUse && !item.Shared && item.Size > 0 {
			oldCache = append(oldCache, diskCandidate{dockerName(item.ID), item.Size})
		}
	}
	for _, volume := range volumes.Items {
		if volume.UsageData == nil || volume.UsageData.Size < 0 || volume.UsageData.RefCount < 0 {
			unknownVolumes++
		} else if volume.UsageData.RefCount == 0 {
			unreferencedVolumes = append(unreferencedVolumes, diskCandidate{dockerName(volume.Name), volume.UsageData.Size})
		}
	}
	infoCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	info, infoErr := engine.Info(infoCtx, client.InfoOptions{})
	cancel()
	root := info.Info.DockerRootDir
	for index, item := range containers.Items {
		if item.State == container.StateExited && item.SizeRw >= 0 {
			stoppedContainers = append(stoppedContainers, diskCandidate{containerName(item), item.SizeRw})
		}
		if index >= maxDockerRows || !filepath.IsAbs(root) || ctx.Err() != nil {
			unknownLogs++
			continue
		}
		bytes, measured := containerLogSize(ctx, engine, item.ID, root)
		if measured {
			logs = append(logs, diskCandidate{containerName(item), bytes})
			logsBytes += bytes
		} else {
			unknownLogs++
		}
	}
	return map[string]any{
		"images":                         makeDiskCategory(images.TotalCount, images.ActiveCount, images.TotalSize, images.Reclaimable, false),
		"container_layers":               makeDiskCategory(containers.TotalCount, containers.ActiveCount, containers.TotalSize, containers.Reclaimable, false),
		"build_cache":                    makeDiskCategory(cache.TotalCount, cache.ActiveCount, cache.TotalSize, cache.Reclaimable, false),
		"volumes":                        makeDiskCategory(volumes.TotalCount, volumes.ActiveCount, volumes.TotalSize, volumes.Reclaimable, unknownVolumes > 0),
		"top_unused_images_unique_bytes": topDiskItems(oldImages), "top_stopped_container_layers": topDiskItems(stoppedContainers),
		"top_unused_build_cache": topDiskItems(oldCache), "top_unreferenced_volumes": topDiskItems(unreferencedVolumes),
		"top_measured_current_log_files": topDiskItems(logs), "unmeasured_current_log_files": unknownLogs,
		"measured_current_log_files_allocated_bytes": logsBytes, "measured_current_log_files": len(logs),
		"volumes_with_unknown_usage_or_references": unknownVolumes, "default_logging_driver": dockerName(info.Info.LoggingDriver),
	}, infoErr != nil || unknownVolumes > 0 || unknownLogs > 0, nil
}

func containerLogSize(ctx context.Context, engine *client.Client, id, root string) (int64, bool) {
	inspectCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	info, err := engine.ContainerInspect(inspectCtx, id, client.ContainerInspectOptions{})
	if err != nil || !filepath.IsAbs(info.Container.LogPath) {
		return 0, false
	}
	log := filepath.Clean(info.Container.LogPath)
	if log == root || !strings.HasPrefix(log, filepath.Clean(root)+string(os.PathSeparator)) {
		return 0, false
	}
	stat, err := os.Lstat(log)
	if err != nil || !stat.Mode().IsRegular() {
		return 0, false
	}
	if details, ok := stat.Sys().(*syscall.Stat_t); ok && details.Blocks >= 0 {
		return details.Blocks * 512, true
	}
	return 0, false
}
