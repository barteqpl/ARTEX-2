package sandbox

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// envUserns holds "<proc root>:<tasks directory>" for the part of TestLinkProtectionInAUserNamespace that runs inside.
// Set by hand, it runs that part as root in a container that exists: ARTEX_TEST_USERNS=/proc:/app/data/tasks.
const envUserns = "ARTEX_TEST_USERNS"

// C11 with nothing replaced: this test starts itself as root of a new user namespace, as in an unprivileged LXD
// container, where two files of the host's root with mode 0600 really answer EACCES.
func TestLinkProtectionInAUserNamespace(t *testing.T) {
	if v := os.Getenv(envUserns); v != "" {
		procRoot, tasks, _ := strings.Cut(v, ":")
		for _, name := range []string{"protected_hardlinks", "protected_symlinks"} {
			p := filepath.Join(procRoot, "sys", "fs", name)
			if _, err := os.ReadFile(p); !errors.Is(err, syscall.EACCES) || !hostRootOnly(p, err) {
				t.Fatalf("not the case this test is about: %s: %v", p, err)
			}
		}
		if c, bad := linkProtection(t.Context(), asTool, procRoot, tasks); bad {
			t.Fatalf("both protections are on, but %+v", c)
		}
		return
	}
	needLinkProtection(t)
	dir := t.TempDir()
	procRoot, tasks := filepath.Join(dir, "proc"), filepath.Join(dir, "tasks")
	// Root of the namespace, seen from outside. The range covers ToolUID and fits in the 65536 ids of an unprivileged
	// container, so that the test also runs in one.
	const hostUID, size = 1000, 40000
	if err := errors.Join(os.Chmod(filepath.Dir(dir), 0o755), os.MkdirAll(filepath.Join(procRoot, "sys", "fs"), 0o755),
		os.WriteFile(filepath.Join(procRoot, "sys", "fs", "protected_hardlinks"), []byte("1\n"), 0o600),
		os.WriteFile(filepath.Join(procRoot, "sys", "fs", "protected_symlinks"), []byte("1\n"), 0o600),
		os.Mkdir(tasks, 0o711), os.Chown(tasks, hostUID, hostUID)); err != nil {
		t.Fatal(err)
	}
	ids := []syscall.SysProcIDMap{{ContainerID: 0, HostID: hostUID, Size: size}}
	cmd := exec.Command("/proc/self/exe", "-test.run=^TestLinkProtectionInAUserNamespace$", "-test.v")
	cmd.Env = append(os.Environ(), envUserns+"="+procRoot+":"+tasks)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER, UidMappings: ids, GidMappings: ids,
		GidMappingsEnableSetgroups: true, Credential: &syscall.Credential{}}
	out, err := cmd.CombinedOutput()
	if errors.Is(err, syscall.EPERM) {
		t.Skipf("no user namespaces here: %v", err)
	}
	if err != nil || !strings.Contains(string(out), "--- PASS") {
		t.Fatalf("%v\n%s", err, out)
	}
}
