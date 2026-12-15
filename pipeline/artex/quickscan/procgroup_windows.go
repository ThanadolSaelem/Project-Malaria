//go:build windows

package quickscan

import "os/exec"

// attachProcessGroupKill is a no-op fallback on Windows where CommandContext handles process kill.
func attachProcessGroupKill(_ *exec.Cmd) {}
