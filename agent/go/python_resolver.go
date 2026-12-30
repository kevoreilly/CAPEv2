package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

const pythonProbeCode = "import sys; assert sys.version_info >= (3, 6); print(sys.executable)"

// resolvePython returns the concrete Python >= 3.6 interpreter binary path,
// unwrapping launchers/shims (e.g. py.exe, WindowsApps PEP 773 shims) so that
// /execpy spawns analyzer.py as a direct child process of the agent (required
// for capemon PPID hiding and pythonpath config).
func (s *AgentServer) resolvePython() (string, error) {
	s.pythonMu.Lock()
	defer s.pythonMu.Unlock()

	if s.resolvedPython != "" {
		if info, err := os.Stat(s.resolvedPython); err == nil && !info.IsDir() {
			return s.resolvedPython, nil
		}
		s.resolvedPython = ""
	}

	var candidates []string
	if s.cfg.PythonPath != "" {
		candidates = append(candidates, s.cfg.PythonPath)
	}
	if envPy := strings.TrimSpace(os.Getenv("CAPE_PYTHON")); envPy != "" {
		candidates = append(candidates, envPy)
	}
	// If an explicit Python path was configured, do not silently fall back to unrelated binaries.
	if len(candidates) == 0 {
		candidates = discoverPlatformPythons()
	}

	seen := make(map[string]bool, len(candidates))
	var lastErr error
	for _, cand := range candidates {
		cand = strings.TrimSpace(cand)
		if cand == "" || seen[cand] {
			continue
		}
		seen[cand] = true

		resolved, err := probePythonExecutable(cand)
		if err == nil {
			s.resolvedPython = resolved
			return resolved, nil
		}
		lastErr = err
	}

	if lastErr != nil {
		return "", fmt.Errorf("no usable Python >= 3.6 interpreter found: %w", lastErr)
	}
	return "", fmt.Errorf("no usable Python >= 3.6 interpreter found")
}

func probePythonExecutable(candidate string) (string, error) {
	binPath, err := exec.LookPath(candidate)
	if err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath, "-c", pythonProbeCode)
	configureHiddenCmd(cmd)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s probe failed: %w (%s)", binPath, err, strings.TrimSpace(stderr.String()))
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) == 0 {
		return "", fmt.Errorf("%s returned empty sys.executable", binPath)
	}
	resolved := strings.TrimSpace(lines[len(lines)-1])
	if resolved == "" {
		return "", fmt.Errorf("%s returned empty sys.executable", binPath)
	}

	info, err := os.Stat(resolved)
	if err != nil || info.IsDir() {
		return "", fmt.Errorf("resolved python path %q is not a file", resolved)
	}
	return resolved, nil
}
