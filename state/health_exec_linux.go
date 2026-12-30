package state

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func validateHealthExec(p HealthProfile) error {
	if err := validateHealthCommand(p); err != nil {
		return err
	}
	_, err := healthExecCredentials(p)
	return err
}

func validateHealthCommand(p HealthProfile) error {
	if !filepath.IsAbs(p.Executable) || filepath.Clean(p.Executable) != p.Executable || p.Executable == "/" || strings.IndexByte(p.Executable, 0) >= 0 {
		return errors.New("exec requires a clean absolute executable path")
	}
	if p.Args == nil {
		return errors.New("exec requires an explicit args array")
	}
	for _, arg := range p.Args {
		if strings.IndexByte(arg, 0) >= 0 {
			return errors.New("exec arguments cannot contain NUL")
		}
	}
	return nil
}

func healthExecCredentials(p HealthProfile) (*syscall.Credential, error) {
	if (p.UID == nil) != (p.GID == nil) || p.UID != nil && (*p.UID == 0 || *p.GID == 0 || *p.UID == ^uint32(0) || *p.GID == ^uint32(0)) {
		return nil, errors.New("exec uid and gid must be supplied together and be unprivileged")
	}
	uid, gid := os.Geteuid(), os.Getegid()
	if uid == 0 {
		if p.UID == nil {
			return nil, errors.New("root must configure an unprivileged exec uid and gid")
		}
		// A capability-restricted root daemon may be able to switch UID but
		// unable to signal the resulting child on timeout.
		header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
		var caps [2]unix.CapUserData
		if unix.Capget(&header, &caps[0]) != nil || caps[0].Effective&(1<<unix.CAP_KILL) == 0 {
			return nil, errors.New("root needs CAP_KILL to cancel exec health checks")
		}
		// With NoSetGroups false, an empty Groups list clears inherited groups.
		return &syscall.Credential{Uid: *p.UID, Gid: *p.GID}, nil
	}
	if gid == 0 || p.UID != nil && (*p.UID != uint32(uid) || *p.GID != uint32(gid)) {
		return nil, errors.New("nonroot exec requires the daemon's own unprivileged uid and gid")
	}
	groups, err := os.Getgroups()
	if err != nil {
		return nil, errors.New("cannot verify supplementary groups for exec")
	}
	for _, group := range groups {
		if group != gid {
			return nil, errors.New("start nonroot Nylon without supplementary groups to enable exec")
		}
	}
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), NoSetGroups: true}, nil
}

type execProbe struct{ profile HealthProfile }

func newExecProbe(spec HealthSpec) healthProbe { return &execProbe{profile: spec.HealthProfile} }
func (*execProbe) close()                      {}

func (p *execProbe) check(ctx context.Context) (uint32, string) {
	if validateHealthCommand(p.profile) != nil {
		return INF, "config_error"
	}
	credentials, err := healthExecCredentials(p.profile)
	if err != nil {
		return INF, "config_error"
	}
	file, err := openHealthExecutable(p.profile.Executable)
	if err != nil {
		return INF, "exec_failed"
	}
	defer func() { _ = file.Close() }()
	return runHealthExec(ctx, file, p.profile.Args, credentials)
}

// Pin each component while walking the path, including symlink targets. O_PATH
// avoids opening devices or blocking on FIFOs before we know the file type.
func openHealthExecutable(path string) (*os.File, error) {
	const flags = unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC
	if !filepath.IsAbs(path) {
		return nil, unix.EACCES
	}
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return nil, err
	}
	defer func() {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}()
	uid := uint32(os.Geteuid())
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return nil, err
	}
	rest := strings.TrimPrefix(path, "/")
	links := 0
	for {
		if stat.Uid != 0 && stat.Uid != uid || stat.Mode&0o022 != 0 {
			return nil, unix.EACCES
		}
		if rest == "" {
			if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&(unix.S_ISUID|unix.S_ISGID) != 0 || stat.Mode&0o111 == 0 {
				return nil, unix.EACCES
			}
			file := os.NewFile(uintptr(fd), path)
			fd = -1
			return file, nil
		}
		if stat.Mode&unix.S_IFMT != unix.S_IFDIR {
			return nil, unix.ENOTDIR
		}
		name, remaining, _ := strings.Cut(rest, "/")
		next, err := unix.Openat(fd, name, flags, 0)
		if err != nil {
			return nil, err
		}
		parent := stat
		if err := unix.Fstat(next, &stat); err != nil {
			_ = unix.Close(next)
			return nil, err
		}
		if stat.Mode&unix.S_IFMT != unix.S_IFLNK {
			_ = unix.Close(fd)
			fd, rest = next, remaining
			continue
		}
		links++
		if links > 40 || stat.Uid != 0 && stat.Uid != uid {
			_ = unix.Close(next)
			return nil, unix.EACCES
		}
		var target [unix.PathMax]byte
		n, err := unix.Readlinkat(next, "", target[:])
		_ = unix.Close(next)
		if err != nil || n == len(target) {
			return nil, unix.EACCES
		}
		stat = parent
		rest = string(target[:n])
		if strings.HasPrefix(rest, "/") {
			_ = unix.Close(fd)
			fd, err = unix.Open("/", flags, 0)
			if err != nil {
				return nil, err
			}
			if err := unix.Fstat(fd, &stat); err != nil {
				return nil, err
			}
			rest = strings.TrimPrefix(rest, "/")
		}
		if remaining != "" {
			rest += "/" + remaining
		}
	}
}

func runHealthExec(ctx context.Context, file *os.File, args []string, credentials *syscall.Credential) (uint32, string) {
	// Execute the verified inode, not a second lookup of a replaceable path.
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", args...)
	cmd.Args[0] = file.Name()
	cmd.ExtraFiles = []*os.File{file}
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Credential: credentials}
	cmd.Cancel = nil // Group cancellation below runs before we reap the leader.
	err := startHealthExec(cmd)
	if err == nil {
		err = waitHealthExec(ctx, cmd)
	}
	if ctx.Err() == context.DeadlineExceeded {
		return INF, "timeout"
	}
	if ctx.Err() != nil {
		return INF, "canceled"
	}
	if err != nil {
		return INF, "exec_failed"
	}
	return 0, ""
}

func startHealthExec(cmd *exec.Cmd) error {
	started := make(chan error, 1)
	go func() {
		// These changes are per-thread and irreversible. Let Go retire this
		// thread on return rather than reuse it for unrelated daemon work.
		runtime.LockOSThread()
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			started <- err
			return
		}
		if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil {
			started <- err
			return
		}
		started <- cmd.Start()
	}()
	return <-started
}

func waitHealthExec(ctx context.Context, cmd *exec.Cmd) error {
	pid := cmd.Process.Pid
	killed := make(chan struct{})
	killGroup := func() {
		_ = unix.Kill(-pid, unix.SIGKILL)
		close(killed)
	}
	stop := context.AfterFunc(ctx, killGroup)
	// WNOWAIT keeps the group ID reserved until all signals are sent. Even a
	// successful check may exit with background children still running.
	var info unix.Siginfo
	var err error
	for {
		err = unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if err != unix.EINTR {
			break
		}
	}
	if !stop() {
		<-killed
	} else if err != unix.ECHILD {
		killGroup()
	}
	waitErr := cmd.Wait()
	if err != nil {
		return err
	}
	return waitErr
}
