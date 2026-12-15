//go:build !windows

package quickscan

import (
	"os/exec"
	"syscall"
)

// attachProcessGroupKill puts the child command in its own process group so that when
// gateCtx is cancelled (by AI Watchdog advance or operator Stop), the entire process tree
// (e.g. node + headless Chromium) is terminated cleanly with zero orphan leaks.
func attachProcessGroupKill(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil && cmd.Process.Pid > 0 {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
}
