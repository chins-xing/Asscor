//go:build !linux

package federation

// isolateChild is a no-op outside Linux; federation process mode is Linux-only
// in deployed kernels.
func isolateChild(pid int) error { return nil }
