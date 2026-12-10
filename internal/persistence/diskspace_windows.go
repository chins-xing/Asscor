//go:build windows

package persistence

// diskFreeBytes has no statfs shim on Windows; callers skip the low-space
// warning instead of guessing (the lab and CI targets are Linux).
func diskFreeBytes(path string) (uint64, bool) {
	return 0, false
}
