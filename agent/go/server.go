package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	AgentVersion   = "0.28"
	Base64Encoding = "base64"

	StatusInit      = "init"
	StatusRunning   = "running"
	StatusComplete  = "complete"
	StatusFailed    = "failed"
	StatusException = "exception"

	defaultMaxLogBytes = 4 * 1024 * 1024
	maxSmallFormBytes  = 16 * 1024 * 1024
)

// Config configures an AgentServer instance.
type Config struct {
	Host           string
	Port           int
	Verbose        bool
	AuthToken      string
	PythonPath     string
	EnableUpdate   bool
	BrowserTempDir string // Optional override for /browser_extension (used in tests).
	ShutdownFn     func() // Optional shutdown callback triggered by /kill.
}

// LogBuffer is a thread-safe, bounded ring-like byte buffer for /logs capture.
type LogBuffer struct {
	mu       sync.Mutex
	buf      []byte
	maxBytes int
}

func NewLogBuffer(maxBytes int) *LogBuffer {
	if maxBytes <= 0 {
		maxBytes = defaultMaxLogBytes
	}
	return &LogBuffer{maxBytes: maxBytes}
}

func (l *LogBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(p) >= l.maxBytes {
		l.buf = append(l.buf[:0], p[len(p)-l.maxBytes:]...)
		return len(p), nil
	}
	overflow := len(l.buf) + len(p) - l.maxBytes
	if overflow > 0 {
		l.buf = append(l.buf[:0], l.buf[overflow:]...)
	}
	l.buf = append(l.buf, p...)
	return len(p), nil
}

func (l *LogBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return string(l.buf)
}

type agentState struct {
	status        string
	description   string
	clientIP      string
	asyncCmd      *exec.Cmd
	asyncPID      int
	asyncExitCode int
	hasExitCode   bool
	// authToken is the per-task token the host sends at pinning. It lives only in agent
	// memory: the environment would leak it to the analyzer, the sample and /environ.
	authToken string
}

// AgentServer implements the CAPE Guest Agent HTTP API.
type AgentServer struct {
	cfg Config

	mux      *http.ServeMux
	features []string

	stateMu sync.Mutex
	state   agentState

	browserMu      sync.Mutex
	browserExtPath string

	pythonMu       sync.Mutex
	resolvedPython string

	logOut *LogBuffer
	logErr *LogBuffer
	logger *log.Logger

	mutexMgr platformMutexManager

	shutdownOnce sync.Once
	httpServer   *http.Server
}

// NewAgentServer builds an isolated AgentServer with all CAPE agent routes wired.
func NewAgentServer(cfg Config) *AgentServer {
	features := []string{
		"execpy",
		"execute",
		"pinning",
		"logs",
		"largefile",
		"unicodepath",
		"subdir_upload",
	}
	if runtime.GOOS == "windows" {
		features = append(features, "mutex", "browser_extension")
	}
	if cfg.EnableUpdate {
		features = append(features, "update")
	}

	s := &AgentServer{
		cfg:      cfg,
		mux:      http.NewServeMux(),
		features: features,
		state: agentState{
			status: StatusInit,
		},
		logOut:   NewLogBuffer(defaultMaxLogBytes),
		logErr:   NewLogBuffer(defaultMaxLogBytes),
		mutexMgr: newPlatformMutexManager(),
	}

	if cfg.Verbose {
		s.logger = log.New(os.Stderr, "", log.LstdFlags)
	} else {
		s.logger = log.New(s.logErr, "", log.LstdFlags)
	}

	s.registerRoutes()
	return s
}

// Close releases platform resources held by the agent (e.g. Windows mutex actor).
func (s *AgentServer) Close() {
	if s.mutexMgr != nil {
		s.mutexMgr.Close()
	}
}

// Handler returns the root http.Handler with security and logging middleware.
func (s *AgentServer) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer cleanupMultipart(r)
		if !s.checkSecurity(w, r) {
			return
		}
		s.mux.ServeHTTP(w, r)
	})
}

func (s *AgentServer) registerRoutes() {
	s.mux.HandleFunc("/", s.handleRoot)
	s.mux.HandleFunc("/status", s.handleStatus)
	s.mux.HandleFunc("/logs", s.handleLogs)
	s.mux.HandleFunc("/system", s.handleSystem)
	s.mux.HandleFunc("/environ", s.handleEnviron)
	s.mux.HandleFunc("/path", s.handlePath)
	s.mux.HandleFunc("/mkdir", s.handleMkdir)
	s.mux.HandleFunc("/mktemp", s.handleMktemp)
	s.mux.HandleFunc("/mkdtemp", s.handleMkdtemp)
	s.mux.HandleFunc("/store", s.handleStore)
	s.mux.HandleFunc("/retrieve", s.handleRetrieve)
	s.mux.HandleFunc("/extract", s.handleExtract)
	s.mux.HandleFunc("/remove", s.handleRemove)
	s.mux.HandleFunc("/execute", s.handleExecute)
	s.mux.HandleFunc("/execpy", s.handleExecPy)
	s.mux.HandleFunc("/pinning", s.handlePinning)
	s.mux.HandleFunc("/kill", s.handleKill)
	s.mux.HandleFunc("/browser_extension", s.handleBrowserExtension)
	s.mux.HandleFunc("/mutex", s.handleMutex)
	if s.cfg.EnableUpdate {
		s.mux.HandleFunc("/update", s.handleUpdate)
	}
}

func cleanupMultipart(r *http.Request) {
	if r != nil && r.MultipartForm != nil {
		_ = r.MultipartForm.RemoveAll()
	}
}

func isTerminalStatus(st string) bool {
	return st == StatusComplete || st == StatusFailed || st == StatusException
}

func parseStatus(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case StatusInit, "1":
		return StatusInit, true
	case StatusRunning, "2":
		return StatusRunning, true
	case StatusComplete, "3":
		return StatusComplete, true
	case StatusFailed, "4":
		return StatusFailed, true
	case StatusException, "5":
		return StatusException, true
	default:
		return "", false
	}
}

func extractClientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String()
	}
	return host
}

func isLoopbackIP(ipStr string) bool {
	if addr, err := netip.ParseAddr(ipStr); err == nil {
		return addr.Unmap().IsLoopback()
	}
	ip := net.ParseIP(ipStr)
	return ip != nil && ip.IsLoopback()
}

func isLocalAnalyzerCallback(clientIP, path, method string) bool {
	if !isLoopbackIP(clientIP) || method != http.MethodPost {
		return false
	}
	return path == "/status" || path == "/browser_extension"
}

// checkSecurity enforces IP pinning (matching agent.py) and optional Bearer auth
// without reading the request body so streaming MultipartReader endpoints work.
func (s *AgentServer) checkSecurity(w http.ResponseWriter, r *http.Request) bool {
	clientIP := extractClientIP(r.RemoteAddr)

	s.stateMu.Lock()
	pinnedIP := s.state.clientIP
	s.stateMu.Unlock()

	if pinnedIP != "" && clientIP != pinnedIP {
		if !isLocalAnalyzerCallback(clientIP, r.URL.Path, r.Method) {
			jsonError(w, http.StatusForbidden, "Agent pinned to different IP", nil)
			return false
		}
	}

	if s.cfg.AuthToken != "" && !isLocalAnalyzerCallback(clientIP, r.URL.Path, r.Method) {
		authHeader := r.Header.Get("Authorization")
		token := strings.TrimPrefix(authHeader, "Bearer ")
		if authHeader == "" {
			token = r.URL.Query().Get("token")
		}
		if subtle.ConstantTimeCompare([]byte(token), []byte(s.cfg.AuthToken)) != 1 {
			jsonError(w, http.StatusForbidden, "Unauthorized", nil)
			return false
		}
	}

	return true
}

func jsonResponse(w http.ResponseWriter, code int, message string, data map[string]any) {
	resp := make(map[string]any, len(data)+2)
	for k, v := range data {
		resp[k] = v
	}
	resp["message"] = message
	if code >= 400 {
		resp["error_code"] = code
	} else {
		resp["status_code"] = code
	}

	encoded, err := json.Marshal(resp)
	if err != nil {
		encoded = []byte(`{"error":"Error serializing json data"}`)
		code = http.StatusInternalServerError
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(encoded)
}

func jsonError(w http.ResponseWriter, code int, message string, data map[string]any) {
	jsonResponse(w, code, message, data)
}

func jsonSuccess(w http.ResponseWriter, message string, data map[string]any) {
	jsonResponse(w, http.StatusOK, message, data)
}

// parseFormFields parses URL query, application/x-www-form-urlencoded, or
// multipart/form-data fields for any HTTP method (including DELETE, which
// net/http's Request.ParseForm skips for body parsing).
func parseFormFields(r *http.Request) (map[string]string, error) {
	fields := make(map[string]string)

	for k, vals := range r.URL.Query() {
		if len(vals) > 0 && vals[len(vals)-1] != "" {
			fields[k] = vals[len(vals)-1]
		}
	}

	if r.Body == nil || r.Method == http.MethodGet || r.Method == http.MethodHead {
		return fields, nil
	}

	ct := r.Header.Get("Content-Type")
	mediaType := ""
	var params map[string]string
	if ct != "" {
		mt, p, err := mime.ParseMediaType(ct)
		if err != nil {
			return nil, fmt.Errorf("invalid Content-Type: %w", err)
		}
		mediaType = strings.ToLower(mt)
		params = p
	}

	switch mediaType {
	case "multipart/form-data":
		boundary := params["boundary"]
		if boundary == "" {
			return nil, fmt.Errorf("missing boundary in multipart/form-data Content-Type")
		}
		mr := multipart.NewReader(io.LimitReader(r.Body, maxSmallFormBytes), boundary)
		for {
			part, err := mr.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("incomplete multipart/form-data body: %w", err)
			}
			name := part.FormName()
			if name != "" && part.FileName() == "" {
				b, readErr := io.ReadAll(io.LimitReader(part, maxSmallFormBytes))
				_ = part.Close()
				if readErr != nil {
					return nil, readErr
				}
				fields[name] = string(b)
			} else {
				_, _ = io.Copy(io.Discard, part)
				_ = part.Close()
			}
		}
	case "application/x-www-form-urlencoded", "":
		body, err := io.ReadAll(io.LimitReader(r.Body, maxSmallFormBytes))
		if err != nil {
			return nil, err
		}
		if len(body) > 0 {
			vals, err := url.ParseQuery(string(body))
			if err != nil {
				return nil, err
			}
			for k, v := range vals {
				if len(v) > 0 && v[len(v)-1] != "" {
					fields[k] = v[len(v)-1]
				}
			}
		}
	}

	return fields, nil
}

func (s *AgentServer) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		jsonError(w, http.StatusNotFound, "Route not found", nil)
		return
	}
	if r.Method != http.MethodGet {
		jsonError(w, http.StatusNotFound, "Route not found", nil)
		return
	}

	featuresCopy := make([]string, len(s.features))
	copy(featuresCopy, s.features)

	jsonSuccess(w, "CAPE Agent!", map[string]any{
		"version":       AgentVersion,
		"features":      featuresCopy,
		"is_user_admin": IsAdmin(),
	})
}

func (s *AgentServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.stateMu.Lock()
		defer s.stateMu.Unlock()

		if !isTerminalStatus(s.state.status) && s.state.asyncCmd != nil {
			s.state.status = StatusRunning
			jsonSuccess(w, "Analysis status", map[string]any{
				"status":      s.state.status,
				"description": s.state.description,
				"process_id":  s.state.asyncPID,
			})
			return
		}

		payload := map[string]any{
			"status":      s.state.status,
			"description": s.state.description,
		}
		if s.state.hasExitCode {
			payload["exitcode"] = s.state.asyncExitCode
			s.state.hasExitCode = false
		}
		jsonSuccess(w, "Analysis status", payload)

	case http.MethodPost:
		fields, err := parseFormFields(r)
		if err != nil {
			jsonError(w, http.StatusBadRequest, fmt.Sprintf("Invalid form data: %v", err), nil)
			return
		}

		parsed, ok := parseStatus(fields["status"])
		if !ok {
			jsonError(w, http.StatusBadRequest, "No valid status has been provided", nil)
			return
		}

		desc := fields["description"]
		s.stateMu.Lock()
		// Once the host has provisioned a task token at pinning, only callers holding it (the
		// analyzer) may set the status, so other in-guest code can't end the analysis early.
		if s.state.authToken != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CAPE-Auth-Token")), []byte(s.state.authToken)) != 1 {
			s.stateMu.Unlock()
			jsonError(w, http.StatusForbidden, "Unauthorized", nil)
			return
		}
		if isTerminalStatus(parsed) {
			s.state.asyncCmd = nil
			s.state.asyncPID = 0
			s.state.hasExitCode = false
		}
		s.state.status = parsed
		s.state.description = desc
		s.stateMu.Unlock()

		jsonSuccess(w, "Analysis status updated", nil)

	default:
		jsonError(w, http.StatusNotFound, "Route not found", nil)
	}
}

func (s *AgentServer) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonError(w, http.StatusNotFound, "Route not found", nil)
		return
	}
	if s.cfg.Verbose {
		jsonSuccess(w, "Agent logs", map[string]any{
			"stdout": "verbose mode, stdout not saved",
			"stderr": "verbose mode, stderr not saved",
		})
		return
	}
	jsonSuccess(w, "Agent logs", map[string]any{
		"stdout": s.logOut.String(),
		"stderr": s.logErr.String(),
	})
}

func platformSystemName() string {
	switch runtime.GOOS {
	case "windows":
		return "Windows"
	case "linux":
		return "Linux"
	case "darwin":
		return "Darwin"
	default:
		if len(runtime.GOOS) == 0 {
			return ""
		}
		return strings.ToUpper(runtime.GOOS[:1]) + runtime.GOOS[1:]
	}
}

func (s *AgentServer) handleSystem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonError(w, http.StatusNotFound, "Route not found", nil)
		return
	}
	jsonSuccess(w, "System", map[string]any{
		"system": platformSystemName(),
	})
}

func (s *AgentServer) handleEnviron(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonError(w, http.StatusNotFound, "Route not found", nil)
		return
	}
	envMap := make(map[string]string)
	for _, entry := range os.Environ() {
		k, v, ok := strings.Cut(entry, "=")
		if ok {
			envMap[k] = v
		}
	}
	jsonSuccess(w, "Environment variables", map[string]any{
		"environ": envMap,
	})
}

func (s *AgentServer) handlePath(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonError(w, http.StatusNotFound, "Route not found", nil)
		return
	}
	ex, err := os.Executable()
	if err != nil {
		ex = os.Args[0]
	}
	absPath, err := filepath.Abs(ex)
	if err != nil {
		absPath = ex
	}
	jsonSuccess(w, "Agent path", map[string]any{
		"filepath": absPath,
	})
}

func (s *AgentServer) handlePinning(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonError(w, http.StatusNotFound, "Route not found", nil)
		return
	}
	clientIP := extractClientIP(r.RemoteAddr)

	s.stateMu.Lock()
	if s.state.clientIP != "" {
		s.stateMu.Unlock()
		jsonError(w, http.StatusInternalServerError, "Agent has already been pinned to an IP!", nil)
		return
	}
	s.state.clientIP = clientIP
	if token := r.Header.Get("X-CAPE-Auth-Token"); token != "" {
		s.state.authToken = token
	} else {
		s.logger.Println("no auth token supplied during pinning; agent authentication is disabled")
	}
	s.stateMu.Unlock()

	jsonSuccess(w, "Successfully pinned Agent", map[string]any{
		"client_ip": clientIP,
	})
}

func (s *AgentServer) handleKill(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonError(w, http.StatusNotFound, "Route not found", nil)
		return
	}
	jsonSuccess(w, "Quit the CAPE Agent", nil)
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}

	s.shutdownOnce.Do(func() {
		if s.cfg.ShutdownFn != nil {
			go s.cfg.ShutdownFn()
			return
		}
		if s.httpServer != nil {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = s.httpServer.Shutdown(ctx)
			}()
		}
	})
}

func randomASCIILetters(n int) string {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "aaaaaaaaaaa"[:n]
	}
	out := make([]byte, n)
	for i, b := range raw {
		out[i] = letters[int(b)%len(letters)]
	}
	return string(out)
}

func writeFileAtomicRetry(path string, data []byte, attempts int) error {
	tmpPath := path + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil {
		_ = os.Remove(tmpPath)
		return writeErr
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return closeErr
	}

	var lastErr error
	for i := 0; i < attempts; i++ {
		if err := replaceFile(tmpPath, path); err != nil {
			lastErr = err
			if i < attempts-1 {
				time.Sleep(50 * time.Millisecond)
			}
			continue
		}
		return nil
	}
	_ = os.Remove(tmpPath)
	return lastErr
}

func (s *AgentServer) handleBrowserExtension(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, http.StatusNotFound, "Route not found", nil)
		return
	}
	fields, err := parseFormFields(r)
	if err != nil {
		jsonError(w, http.StatusBadRequest, fmt.Sprintf("Invalid form data: %v", err), nil)
		return
	}

	networkData := fields["networkData"]

	s.browserMu.Lock()
	defer s.browserMu.Unlock()

	needDir := s.browserExtPath == ""
	if !needDir {
		info, statErr := os.Stat(filepath.Dir(s.browserExtPath))
		if statErr != nil || !info.IsDir() {
			needDir = true
		}
	}
	if needDir {
		extTmpDir, err := os.MkdirTemp(s.cfg.BrowserTempDir, "")
		if err != nil {
			jsonError(w, http.StatusInternalServerError, "Error creating temporary directory", map[string]any{
				"traceback": err.Error(),
			})
			return
		}
		extFile := "bext_" + randomASCIILetters(11) + ".json"
		s.browserExtPath = filepath.Join(extTmpDir, extFile)
	}

	if networkData != "" {
		if err := writeFileAtomicRetry(s.browserExtPath, []byte(networkData), 5); err != nil {
			jsonError(w, http.StatusInternalServerError, "Error writing the browser extension log", map[string]any{
				"traceback": err.Error(),
			})
			return
		}
	}

	jsonSuccess(w, "OK", nil)
}

func (s *AgentServer) handleMutex(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		jsonError(w, http.StatusNotFound, "Route not found", nil)
		return
	}
	fields, err := parseFormFields(r)
	if err != nil {
		jsonError(w, http.StatusBadRequest, fmt.Sprintf("Invalid form data: %v", err), nil)
		return
	}
	s.mutexMgr.HandleHTTP(w, r.Method, fields["mutex"])
}

func getLocalIPv4s() map[string]bool {
	ips := make(map[string]bool)
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ips
	}
	for _, addr := range addrs {
		if ipNet, ok := addr.(*net.IPNet); ok {
			if parsed, err := netip.ParseAddr(ipNet.IP.String()); err == nil {
				ips[parsed.Unmap().String()] = true
			}
		}
	}
	if host, err := os.Hostname(); err == nil {
		if resolved, err := net.LookupHost(host); err == nil {
			for _, ip := range resolved {
				if parsed, err := netip.ParseAddr(ip); err == nil {
					ips[parsed.Unmap().String()] = true
				}
			}
		}
	}
	return ips
}
