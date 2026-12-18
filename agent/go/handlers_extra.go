package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// handleUpdate replaces the running agent binary and restarts it.
// Only registered when -enable-update is explicitly enabled.
func (s *AgentServer) handleUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, http.StatusNotFound, "Route not found", nil)
		return
	}

	upload, err := parseStreamingUpload(r, "file")
	if err != nil {
		jsonError(w, http.StatusBadRequest, fmt.Sprintf("Invalid form data: %v", err), nil)
		return
	}
	defer upload.cleanup()

	if !upload.hasFile {
		jsonError(w, http.StatusBadRequest, "No file provided", nil)
		return
	}

	if expected := strings.ToLower(strings.TrimSpace(upload.fields["sha256"])); expected != "" {
		actual, hashErr := fileSHA256(upload.filePath)
		if hashErr != nil {
			jsonError(w, http.StatusInternalServerError, fmt.Sprintf("Cannot verify update hash: %v", hashErr), nil)
			return
		}
		if actual != expected {
			jsonError(w, http.StatusBadRequest, "SHA256 mismatch for uploaded binary", nil)
			return
		}
	}

	currentExe, err := os.Executable()
	if err != nil {
		jsonError(w, http.StatusInternalServerError, fmt.Sprintf("Cannot find own executable path: %v", err), nil)
		return
	}

	dir := filepath.Dir(currentExe)
	newExe := currentExe + ".new"
	oldExe := currentExe + ".old"

	_ = os.Remove(newExe)
	_ = os.Remove(oldExe)

	if err := moveSpilledFile(upload.filePath, newExe); err != nil {
		jsonError(w, http.StatusInternalServerError, fmt.Sprintf("Cannot stage new binary: %v", err), nil)
		return
	}
	upload.filePath = ""
	_ = os.Chmod(newExe, 0755)

	if err := os.Rename(currentExe, oldExe); err != nil {
		_ = os.Remove(newExe)
		jsonError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to move current exe: %v", err), nil)
		return
	}

	if err := os.Rename(newExe, currentExe); err != nil {
		_ = os.Rename(oldExe, currentExe)
		_ = os.Remove(newExe)
		jsonError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to replace exe: %v", err), nil)
		return
	}

	cmd := exec.Command(currentExe, os.Args[1:]...)
	cmd.Dir = dir
	configureHiddenCmd(cmd)
	if err := cmd.Start(); err != nil {
		_ = os.Rename(oldExe, currentExe)
		jsonError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to restart agent: %v", err), nil)
		return
	}

	jsonSuccess(w, "Agent updated and restarting", nil)
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}

	go func() {
		time.Sleep(500 * time.Millisecond)
		os.Exit(0)
	}()
}
