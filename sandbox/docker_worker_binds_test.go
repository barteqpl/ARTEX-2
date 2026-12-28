package sandbox

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The worker sees its task's directory at /workspace and at the panel's path, which is the one agents are given, and
// nothing else of the host. Docker refuses a relative target, so a relative root is made absolute.
func TestWorkerMountsTheTaskDirAtBothPaths(t *testing.T) {
	t.Chdir(t.TempDir())
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for root, panelDir := range map[string]string{
		filepath.Join(cwd, "custom", "root"): filepath.Join(cwd, "custom", "root", "task-1"),
		"data/tasks":                         filepath.Join(cwd, "data", "tasks", "task-1"),
	} {
		d := &recoverDocker{running: map[string]bool{}}
		binds := map[string][]string{}
		b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/containers/create" {
				var spec struct{ HostConfig struct{ Binds []string } }
				if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
					t.Error(err)
				}
				d.mu.Lock()
				binds[r.URL.Query().Get("name")] = spec.HostConfig.Binds
				d.mu.Unlock()
			}
			d.ServeHTTP(w, r)
		}))
		b.cfg.WorkspaceRoot, b.cfg.AuditRoot = root, t.TempDir()
		b.cfg.HostWorkspaceRoot = "/srv/artex/tasks"
		if _, err := b.Exec(t.Context(), "task-1", recoverExecReq); err != nil {
			t.Fatal(err)
		}
		want := []string{"/srv/artex/tasks/task-1:/workspace:rw", "/srv/artex/tasks/task-1:" + panelDir + ":rw"}
		if got := binds["artex-worker-task-1"]; !slices.Equal(got, want) {
			t.Errorf("root %s: the worker mounts %v, want %v", root, got, want)
		}
	}
}

// The same with real containers, through pause, recovery and delete. Enable with ARTEX_SANDBOX_DOCKER_TEST=1 after
// building the images. The runner's variables name other images or roots; in a container, mount the roots, and their
// path on the host is found as the runner finds it.
func TestDockerWorkerTaskDirAtBothPaths(t *testing.T) {
	if os.Getenv("ARTEX_SANDBOX_DOCKER_TEST") != "1" {
		t.Skip("set ARTEX_SANDBOX_DOCKER_TEST=1 to run live Docker worker tests")
	}
	cfg := DockerConfig{
		WorkerImage: os.Getenv(EnvWorkerImage), ProxyImage: os.Getenv(EnvProxyImage),
		WorkspaceRoot: cmp.Or(os.Getenv(EnvWorkspaceRoot), t.TempDir()), AuditRoot: cmp.Or(os.Getenv(EnvAuditRoot), t.TempDir()),
		TaskNetPrefix: "artex-test-binds-", EgressNet: "artex-test-binds-egress",
	}
	b := NewDockerBackend(cfg)
	ctx := context.Background()
	if err := b.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	task := fmt.Sprintf("binds-%d", time.Now().UnixNano()%1e9)
	sibling := task + "-other"
	panel := filepath.Join(cfg.WorkspaceRoot, task)
	for _, dir := range []string{panel, filepath.Join(cfg.WorkspaceRoot, sibling), filepath.Join(cfg.AuditRoot, task)} {
		if err := os.MkdirAll(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(dir, 0o777) // writable for the worker when the test is not root
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
	}
	t.Cleanup(func() {
		_ = b.Delete(ctx, task)
		_ = b.removeNetwork(ctx, cfg.EgressNet)
	})
	for name, dir := range map[string]string{"panel.txt": task, "other.txt": sibling} {
		if err := os.WriteFile(filepath.Join(cfg.WorkspaceRoot, dir, name), []byte("from the panel\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run := func(b *DockerBackend, script string) string {
		t.Helper()
		res, err := b.Exec(ctx, task, ExecRequest{Argv: []string{"bash", "-c", script}, Workdir: "/workspace", TimeoutMS: 20000})
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(res.Stdout + res.Stderr)
	}
	type container struct {
		ID         string `json:"Id"`
		Config     map[string]any
		HostConfig map[string]any
		Mounts     []struct{ Source, Destination string }
	}
	inspect := func() (c container) {
		t.Helper()
		resp, err := b.dockerDo(ctx, http.MethodGet, "/containers/artex-worker-"+task+"/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if err := json.NewDecoder(resp.Body).Decode(&c); err != nil || c.ID == "" {
			t.Fatalf("inspect the worker: HTTP %d %v", resp.StatusCode, err)
		}
		return c
	}

	// One directory at two paths, both ways, and nothing of another task beside it.
	bothPaths := "cat " + panel + "/panel.txt && mkdir -p " + panel + "/i1 && cd " + panel + "/i1 && echo a > a && cat /workspace/i1/a && " +
		"echo b > /workspace/b && cat " + panel + "/b && [ /workspace -ef " + panel + " ] && ls -A " + cfg.WorkspaceRoot
	if got, want := run(b, bothPaths), "from the panel\na\nb\n"+task; got != want {
		t.Fatalf("in the worker:\n%s\nwant:\n%s", got, want)
	}
	if raw, err := os.ReadFile(filepath.Join(panel, "i1", "a")); err != nil || string(raw) != "a\n" {
		t.Errorf("the worker's file in the panel: %q %v", raw, err)
	}
	w := inspect()
	host := b.hostTaskDir(ctx, task)
	dests := []string{}
	for _, m := range w.Mounts {
		if m.Source != host {
			t.Errorf("the worker mounts %s at %s", m.Source, m.Destination)
		}
		dests = append(dests, m.Destination)
	}
	slices.Sort(dests)
	if want := []string{"/workspace", panel}; len(dests) != 2 || !slices.Contains(dests, want[0]) || !slices.Contains(dests, want[1]) {
		t.Errorf("mounted at %v, want %v", dests, want)
	}

	// Pause ends a process that works at the panel's path and keeps the files.
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = b.Exec(ctx, task, ExecRequest{Argv: []string{"bash", "-c", "cd " + panel + " && touch started && exec sleep 300"}, Workdir: "/workspace", TimeoutMS: 60000})
	}()
	for i := 0; i < 100 && !fileExists(filepath.Join(panel, "started")); i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if err := b.Kill(ctx, task); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the process survived the pause")
	}
	if got := run(b, "pgrep -x sleep; cat "+panel+"/b"); got != "b" {
		t.Errorf("after the pause: %q", got)
	}

	// A worker of an older runner has only /workspace. A new runner adopts it as it is, and only a new worker gets both.
	w.Config["HostConfig"] = w.HostConfig
	w.HostConfig["Binds"] = []string{host + ":/workspace:rw"}
	if err := b.removeContainer(ctx, w.ID); err != nil {
		t.Fatal(err)
	}
	old, err := b.createContainer(ctx, "artex-worker-"+task, w.Config)
	if err != nil {
		t.Fatal(err)
	}
	b = NewDockerBackend(cfg)
	if _, err := b.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if got := run(b, "cat /workspace/b; [ -e "+panel+" ] || echo no panel path"); got != "b\nno panel path" {
		t.Errorf("in the recovered worker: %q", got)
	}
	if id := inspect().ID; id != old {
		t.Errorf("the recovered worker %s was replaced by %s", old, id)
	}
	if err := b.removeContainer(ctx, old); err != nil {
		t.Fatal(err)
	}
	if got := run(b, "cat /workspace/b "+panel+"/b"); got != "b\nb" {
		t.Errorf("in the worker created after it: %q", got)
	}

	// Delete removes the containers and the network, and no file.
	if err := b.Delete(ctx, task); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/containers/artex-worker-" + task + "/json", "/containers/artex-egress-" + task + "/json", "/networks/" + cfg.TaskNetPrefix + task} {
		resp, err := b.dockerDo(ctx, http.MethodGet, p, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s after delete: HTTP %d", p, resp.StatusCode)
		}
	}
	if raw, err := os.ReadFile(filepath.Join(panel, "b")); err != nil || string(raw) != "b\n" {
		t.Errorf("the task's file after delete: %q %v", raw, err)
	}
}
