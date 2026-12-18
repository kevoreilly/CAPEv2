//go:build !windows

package main

import (
	"errors"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"syscall"
)

var defaultUnixFileMode = computeDefaultUnixFileMode()

func computeDefaultUnixFileMode() os.FileMode {
	cur := syscall.Umask(0o022)
	syscall.Umask(cur)
	return os.FileMode(0o666 &^ cur)
}

func IsAdmin() bool {
	return os.Geteuid() == 0
}

func ApplyMkdtempPermissions(_ string) {
	// No-op on Unix (tempfile.mkdtemp uses 0700).
}

func configureHiddenCmd(_ *exec.Cmd) {
	// No console window concept on Unix.
}

func newShellCommand(command string) *exec.Cmd {
	return exec.Command("/bin/sh", "-c", command)
}

func replaceFile(src, dst string) error {
	return os.Rename(src, dst)
}

func isCrossDeviceError(err error) bool {
	return errors.Is(err, syscall.EXDEV)
}

func applyDefaultFileMode(path string) {
	_ = os.Chmod(path, defaultUnixFileMode)
}

func makeWritable(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	return os.Chmod(path, info.Mode().Perm()|0o200)
}

func discoverPlatformPythons() []string {
	return []string{
		"python3",
		"python",
		"/usr/bin/python3",
		"/usr/local/bin/python3",
	}
}

type platformMutexManager interface {
	HandleHTTP(w http.ResponseWriter, method, mutexName string)
	Close()
}

type unixMutexManager struct{}

func newPlatformMutexManager() platformMutexManager {
	return &unixMutexManager{}
}

func (m *unixMutexManager) HandleHTTP(w http.ResponseWriter, _, _ string) {
	jsonError(w, http.StatusBadRequest, "mutex feature not supported on "+runtime.GOOS, nil)
}

func (m *unixMutexManager) Close() {}
