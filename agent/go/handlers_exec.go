package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os/exec"
	"runtime"
	"strings"
	"unicode"
)

// splitCommand splits a command string into argv tokens without external deps.
// On Unix it follows POSIX shlex rules; on Windows it preserves backslashes in
// file paths while handling double quotes and escaped double quotes.
func splitCommand(cmd string) ([]string, error) {
	if runtime.GOOS == "windows" {
		return splitWindowsCommand(cmd)
	}
	return splitPOSIXCommand(cmd)
}

func splitPOSIXCommand(input string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inToken := false
	inSingle := false
	inDouble := false
	escaped := false

	for _, r := range input {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			inToken = true
			continue
		}
		if inSingle {
			if r == '\'' {
				inSingle = false
			} else {
				cur.WriteRune(r)
			}
			inToken = true
			continue
		}
		if inDouble {
			switch r {
			case '"':
				inDouble = false
			case '\\':
				escaped = true
			default:
				cur.WriteRune(r)
			}
			inToken = true
			continue
		}
		switch {
		case r == '\\':
			escaped = true
			inToken = true
		case r == '\'':
			inSingle = true
			inToken = true
		case r == '"':
			inDouble = true
			inToken = true
		case unicode.IsSpace(r):
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteRune(r)
			inToken = true
		}
	}

	if escaped || inSingle || inDouble {
		return nil, fmt.Errorf("unterminated quote or escape in command")
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args, nil
}

func splitWindowsCommand(input string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inToken := false
	inQuotes := false
	runes := []rune(input)

	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if r == '\\' {
			// Count consecutive backslashes; they only escape a following '"'.
			bsCount := 1
			for i+1 < len(runes) && runes[i+1] == '\\' {
				bsCount++
				i++
			}
			if i+1 < len(runes) && runes[i+1] == '"' {
				for j := 0; j < bsCount/2; j++ {
					cur.WriteRune('\\')
				}
				if bsCount%2 == 1 {
					cur.WriteRune('"')
					i++
				}
			} else {
				for j := 0; j < bsCount; j++ {
					cur.WriteRune('\\')
				}
			}
			inToken = true
			continue
		}
		if r == '"' {
			inQuotes = !inQuotes
			inToken = true
			continue
		}
		if !inQuotes && unicode.IsSpace(r) {
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
			continue
		}
		cur.WriteRune(r)
		inToken = true
	}

	if inQuotes {
		return nil, fmt.Errorf("unterminated quote in command")
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args, nil
}

func encodeOutput(raw []byte, asBase64 bool) string {
	if asBase64 {
		return base64.StdEncoding.EncodeToString(raw)
	}
	return string(raw)
}

func (s *AgentServer) handleExecute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, http.StatusNotFound, "Route not found", nil)
		return
	}
	fields, err := parseFormFields(r)
	if err != nil {
		jsonError(w, http.StatusBadRequest, fmt.Sprintf("Invalid form data: %v", err), nil)
		return
	}

	command := fields["command"]
	if command == "" {
		jsonError(w, http.StatusBadRequest, "No command has been provided", nil)
		return
	}

	clientIP := extractClientIP(r.RemoteAddr)
	localIPs := getLocalIPv4s()
	isLocal := isLoopbackIP(clientIP) || localIPs[clientIP]
	if isLocal && command != "date" && command != "cmd /c date /t" {
		jsonError(w, http.StatusInternalServerError, "Not allowed to execute commands", nil)
		return
	}

	asyncExec := fields["async"] != ""
	useShell := fields["shell"] != ""
	cwd := fields["cwd"]
	asBase64 := fields["encoding"] == Base64Encoding

	var cmd *exec.Cmd
	if useShell {
		cmd = newShellCommand(command)
	} else {
		parts, splitErr := splitCommand(command)
		if splitErr != nil || len(parts) == 0 {
			s.stateMu.Lock()
			s.state.status = StatusFailed
			s.state.description = "Error execute command"
			s.stateMu.Unlock()
			jsonError(w, http.StatusInternalServerError, fmt.Sprintf("Error executing command: %v", splitErr), nil)
			return
		}
		cmd = exec.Command(parts[0], parts[1:]...)
		configureHiddenCmd(cmd)
	}

	if cwd != "" {
		cmd.Dir = cwd
	}

	if asyncExec {
		if err := cmd.Start(); err != nil {
			s.stateMu.Lock()
			s.state.status = StatusFailed
			s.state.description = "Error execute command"
			s.stateMu.Unlock()
			jsonError(w, http.StatusInternalServerError, fmt.Sprintf("Error executing command: %v", err), map[string]any{
				"traceback": err.Error(),
			})
			return
		}
		// Reap child in background without touching state.asyncCmd or status
		// (matching agent.py's do_execute async semantics).
		go func(c *exec.Cmd) {
			_ = c.Wait()
		}(cmd)

		s.stateMu.Lock()
		s.state.status = StatusRunning
		s.state.description = ""
		s.stateMu.Unlock()

		jsonSuccess(w, "Successfully executed command", map[string]any{
			"stdout": nil,
			"stderr": nil,
		})
		return
	}

	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	runErr := cmd.Run()
	if runErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(runErr, &exitErr) {
			s.stateMu.Lock()
			s.state.status = StatusFailed
			s.state.description = "Error execute command"
			s.stateMu.Unlock()
			jsonError(w, http.StatusInternalServerError, fmt.Sprintf("Error executing command: %v", runErr), map[string]any{
				"traceback": runErr.Error(),
			})
			return
		}
	}

	s.stateMu.Lock()
	s.state.status = StatusRunning
	s.state.description = ""
	s.stateMu.Unlock()

	jsonSuccess(w, "Successfully executed command", map[string]any{
		"stdout": encodeOutput(stdoutBuf.Bytes(), asBase64),
		"stderr": encodeOutput(stderrBuf.Bytes(), asBase64),
	})
}

func (s *AgentServer) handleExecPy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, http.StatusNotFound, "Route not found", nil)
		return
	}
	fields, err := parseFormFields(r)
	if err != nil {
		jsonError(w, http.StatusBadRequest, fmt.Sprintf("Invalid form data: %v", err), nil)
		return
	}

	filepathStr := fields["filepath"]
	if filepathStr == "" {
		jsonError(w, http.StatusBadRequest, "No Python file has been provided", nil)
		return
	}

	asyncExec := fields["async"] != ""
	asBase64 := fields["encoding"] == Base64Encoding
	cwd := fields["cwd"]

	pythonBin, err := s.resolvePython()
	if err != nil {
		s.stateMu.Lock()
		s.state.status = StatusFailed
		s.state.description = "Error executing Python command"
		s.stateMu.Unlock()
		jsonError(w, http.StatusInternalServerError, fmt.Sprintf("Error executing Python command: %v", err), map[string]any{
			"traceback": err.Error(),
		})
		return
	}

	cmd := exec.Command(pythonBin, filepathStr)
	configureHiddenCmd(cmd)
	if cwd != "" {
		cmd.Dir = cwd
	}

	if asyncExec {
		s.stateMu.Lock()
		if s.state.status == StatusRunning && s.state.asyncCmd != nil {
			s.stateMu.Unlock()
			jsonError(w, http.StatusBadRequest, "Async process already running.", nil)
			return
		}

		if err := cmd.Start(); err != nil {
			s.state.status = StatusFailed
			s.state.description = "Error executing Python command"
			s.stateMu.Unlock()
			jsonError(w, http.StatusInternalServerError, fmt.Sprintf("Error executing Python command: %v", err), map[string]any{
				"traceback": err.Error(),
			})
			return
		}

		pid := cmd.Process.Pid
		s.state.status = StatusRunning
		s.state.description = ""
		s.state.asyncCmd = cmd
		s.state.asyncPID = pid
		s.state.hasExitCode = false
		s.stateMu.Unlock()

		go func(c *exec.Cmd) {
			waitErr := c.Wait()
			exitCode := 0
			if waitErr != nil {
				var ee *exec.ExitError
				if errors.As(waitErr, &ee) {
					exitCode = ee.ExitCode()
				} else {
					exitCode = -1
				}
			}

			s.stateMu.Lock()
			defer s.stateMu.Unlock()
			// Preserve terminal status set via POST /status (which clears asyncCmd).
			if s.state.asyncCmd != c {
				return
			}
			s.state.asyncCmd = nil
			s.state.asyncPID = 0
			s.state.asyncExitCode = exitCode
			s.state.hasExitCode = true
			if exitCode == 0 {
				s.state.status = StatusComplete
				s.state.description = ""
			} else {
				s.state.status = StatusFailed
				s.state.description = fmt.Sprintf("Exited with exit code %d", exitCode)
			}
		}(cmd)

		jsonSuccess(w, "Successfully spawned command", map[string]any{
			"process_id": pid,
		})
		return
	}

	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	runErr := cmd.Run()
	stdout := encodeOutput(stdoutBuf.Bytes(), asBase64)
	stderr := encodeOutput(stderrBuf.Bytes(), asBase64)

	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			const msg = "Error executing python command."
			s.stateMu.Lock()
			s.state.status = StatusFailed
			s.state.description = msg
			s.stateMu.Unlock()
			jsonError(w, http.StatusBadRequest, msg, map[string]any{
				"stdout":   stdout,
				"stderr":   stderr,
				"exitcode": exitErr.ExitCode(),
			})
			return
		}

		s.stateMu.Lock()
		s.state.status = StatusFailed
		s.state.description = "Error executing Python command"
		s.stateMu.Unlock()
		jsonError(w, http.StatusInternalServerError, fmt.Sprintf("Error executing Python command: %v", runErr), map[string]any{
			"traceback": runErr.Error(),
		})
		return
	}

	s.stateMu.Lock()
	s.state.status = StatusComplete
	s.state.description = ""
	s.stateMu.Unlock()

	jsonSuccess(w, "Successfully executed command", map[string]any{
		"stdout": stdout,
		"stderr": stderr,
	})
}
