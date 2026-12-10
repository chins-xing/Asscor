//go:build persistence && linux

package persistence

import "testing"

// TestDiskFreeBytesOnLinux proves the low-space warning has a working statfs
// shim on the deployment target (the Windows build deliberately reports
// ok=false and skips the warning).
func TestDiskFreeBytesOnLinux(t *testing.T) {
	free, ok := diskFreeBytes(t.TempDir())
	if !ok {
		t.Fatal("diskFreeBytes must work on linux")
	}
	if free == 0 {
		t.Error("diskFreeBytes reported 0 free bytes")
	}
}
