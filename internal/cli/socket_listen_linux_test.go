//go:build linux

package cli

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// TestSocketPathEnvOverridesDefault pins U-62: NewCLIModule used to hardcode
// the default path, so serveCLI always took the m.socketPath branch and
// ASSCOR_CLI_SOCKET was a dead setting.
func TestSocketPathEnvOverridesDefault(t *testing.T) {
	m := NewCLIModule()
	if m.socketPath != "" {
		t.Fatalf("NewCLIModule socketPath = %q, want empty so the env can win", m.socketPath)
	}
	want := filepath.Join(t.TempDir(), "custom.sock")
	t.Setenv("ASSCOR_CLI_SOCKET", want)
	if got := socketPath(); got != want {
		t.Errorf("socketPath() = %q, want %q", got, want)
	}
}

// TestListenSocketRefusesLiveListener proves a second kernel cannot steal the
// CLI socket: the live listener keeps accepting, and the newcomer gets an
// error instead of unlinking the path.
func TestListenSocketRefusesLiveListener(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cli.sock")
	live, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer live.Close()

	if ln, err := listenSocket(path); err == nil {
		ln.Close()
		t.Fatal("listenSocket must refuse a socket another process is serving")
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("live CLI socket was clobbered: %v", err)
	}
	conn.Close()
}

// TestListenSocketReplacesStaleSocket keeps the recovery path: a leftover
// socket file with no listener is removed and rebound.
func TestListenSocketReplacesStaleSocket(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cli.sock")
	stale, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	if ul, ok := stale.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false) // leave the stale file behind
	}
	stale.Close()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("stale socket missing: %v", err)
	}

	ln, err := listenSocket(path)
	if err != nil {
		t.Fatalf("listenSocket on stale path: %v", err)
	}
	ln.Close()
}
