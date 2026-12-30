package state

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestHealthExecValidation(t *testing.T) {
	zero, nobody, invalid := uint32(0), uint32(65534), ^uint32(0)
	for _, p := range []HealthProfile{
		{Executable: "check", Args: []string{}},
		{Executable: "/bin/../check", Args: []string{}},
		{Executable: "/bin/check\x00", Args: []string{}},
		{Executable: "/bin/check"},
		{Executable: "/bin/check", Args: []string{"bad\x00arg"}},
	} {
		if validateHealthCommand(p) == nil {
			t.Errorf("accepted invalid command %q %q", p.Executable, p.Args)
		}
	}
	p := HealthProfile{Executable: "/bin/true", Args: []string{}}
	for _, ids := range [][2]*uint32{{&zero, &nobody}, {&nobody, &zero}, {&invalid, &nobody}, {&nobody, &invalid}, {&nobody, nil}, {nil, &nobody}} {
		p.UID, p.GID = ids[0], ids[1]
		if validateHealthExec(p) == nil {
			t.Error("accepted unsafe credentials")
		}
	}
	p.UID, p.GID = nil, nil
	if os.Geteuid() == 0 {
		if validateHealthExec(p) == nil {
			t.Fatal("root exec accepted without an explicit downgrade")
		}
		p.UID, p.GID = &nobody, &nobody
	} else {
		groups, err := os.Getgroups()
		if err != nil {
			t.Fatal(err)
		}
		if os.Getegid() == 0 || slices.ContainsFunc(groups, func(g int) bool { return g != os.Getegid() }) {
			if validateHealthExec(p) == nil {
				t.Fatal("accepted inherited privileged groups")
			}
			return
		}
	}
	if err := validateHealthExec(p); err != nil {
		t.Fatal(err)
	}
	if metric, reason := newExecProbe(HealthSpec{HealthProfile: p}).check(t.Context()); metric != 0 || reason != "" {
		t.Fatalf("valid check failed: %d %q", metric, reason)
	}
}

func TestHealthExecRejectsUnsafePath(t *testing.T) {
	writable := t.TempDir() + "/check"
	if err := os.WriteFile(writable, []byte("exit 0"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(writable, 0o722); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/dev/null", "/etc/passwd", "/usr/bin", writable} {
		if f, err := openHealthExecutable(path); err == nil {
			_ = f.Close()
			t.Errorf("accepted %s", path)
		}
	}
}

func TestHealthExecResult(t *testing.T) {
	for _, tc := range []struct {
		path   string
		args   []string
		metric uint32
		reason string
	}{
		{"/bin/true", nil, 0, ""},
		{"/bin/false", nil, INF, "exec_failed"},
		{"/bin/sleep", []string{"30"}, INF, "timeout"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			f, err := openHealthExecutable(tc.path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			limit := 5 * time.Second
			if tc.reason == "timeout" {
				limit = 100 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(t.Context(), limit)
			defer cancel()
			metric, reason := runHealthExec(ctx, f, tc.args, healthTestCredentials(t))
			if metric != tc.metric || reason != tc.reason {
				t.Fatalf("got %d %q, want %d %q", metric, reason, tc.metric, tc.reason)
			}
		})
	}
}

// Exercise process management even when the test runner has extra groups and
// would be refused as a daemon identity. Root still drops privileges.
func healthTestCredentials(t *testing.T) *syscall.Credential {
	t.Helper()
	if os.Geteuid() != 0 {
		return nil
	}
	nobody := uint32(65534)
	cred, err := healthExecCredentials(HealthProfile{UID: &nobody, GID: &nobody})
	if err != nil {
		t.Fatal(err)
	}
	return cred
}

func TestHealthExecCancelReapsGroup(t *testing.T) {
	t.Setenv("NYLON_HEALTH_TEST_PARENT", "parent-only")
	addr := fmt.Sprintf("@nylon-exec-%d", os.Getpid())
	listener, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: addr, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	if err := listener.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	result := make(chan string, 1)
	cred := healthTestCredentials(t)
	args := []string{"-test.run=^TestHealthExecChild$", "--", addr, "$HOME; *", fmt.Sprint(cred != nil)}
	go func() {
		_, reason := runHealthExec(ctx, f, args, cred)
		result <- reason
	}()
	var data [64]byte
	n, err := listener.Read(data[:])
	cancel()
	if err != nil {
		t.Fatalf("child did not confirm isolation and startup: %v (%s)", err, <-result)
	}
	var leader, child int
	if _, err := fmt.Sscan(string(data[:n]), &leader, &child); err != nil {
		t.Fatal(err)
	}
	if reason := <-result; reason != "canceled" {
		t.Fatalf("cancel returned %q", reason)
	}
	if err := unix.Kill(leader, 0); err != unix.ESRCH {
		t.Fatalf("group leader not reaped: %v", err)
	}
	// Grandchildren are reaped by init, not by the daemon. A zombie has
	// already exited even in containers whose PID 1 delays reaping.
	deadline := time.Now().Add(2 * time.Second)
	for {
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", child))
		if os.IsNotExist(err) || strings.Contains(string(stat), ") Z ") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("child survived cancellation: %s (%v)", stat, err)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestHealthExecChild(t *testing.T) {
	if len(os.Args) != 6 || os.Args[2] != "--" || !strings.HasPrefix(os.Args[3], "@nylon-exec-") {
		return
	}
	wd, err := os.Getwd()
	if err != nil || wd != "/" || os.Getenv("NYLON_HEALTH_TEST_PARENT") != "" || os.Args[4] != "$HOME; *" || os.Geteuid() == 0 {
		t.Fatal("invalid child environment, arguments or identity")
	}
	if os.Args[5] == "true" {
		groups, err := os.Getgroups()
		if err != nil || len(groups) != 0 || os.Geteuid() != 65534 || os.Getegid() != 65534 {
			t.Fatal("incomplete credential downgrade")
		}
	}
	conn, err := net.Dial("unixgram", os.Args[3])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	child := exec.Command("/bin/sleep", "30")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(conn, "%d %d", os.Getpid(), child.Process.Pid); err != nil {
		t.Fatal(err)
	}
	_ = child.Wait()
}
