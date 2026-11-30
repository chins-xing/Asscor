//go:build linux

package federation

import (
	"fmt"
	"os"
	"path/filepath"
)

// isolateChild places the federation child in a hard memory cgroup and makes
// it the preferred OOM victim. Linux fail-closed: if cgroup v2 memory control
// is unavailable, the child is not started (kernel keeps serving 50051/50052).
func isolateChild(pid int) error {
	if err := os.WriteFile(fmt.Sprintf("/proc/%d/oom_score_adj", pid), []byte("1000"), 0o644); err != nil {
		return fmt.Errorf("set oom_score_adj: %w", err)
	}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		return fmt.Errorf("cgroup v2 unavailable: %w", err)
	}
	dir := "/sys/fs/cgroup/asscor-federation"
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create cgroup: %w", err)
	}
	_ = os.WriteFile("/sys/fs/cgroup/cgroup.subtree_control", []byte("+memory"), 0o644)
	if err := os.WriteFile(filepath.Join(dir, "memory.max"), []byte("768M"), 0o644); err != nil {
		return fmt.Errorf("set memory.max: %w", err)
	}
	_ = os.WriteFile(filepath.Join(dir, "memory.swap.max"), []byte("0"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "pids.max"), []byte("64"), 0o644)
	if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(fmt.Sprintf("%d", pid)), 0o644); err != nil {
		return fmt.Errorf("attach child: %w", err)
	}
	return nil
}
