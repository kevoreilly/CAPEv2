package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestServer(t *testing.T, cfg Config) (*AgentServer, *httptest.Server) {
	t.Helper()
	if cfg.BrowserTempDir == "" {
		cfg.BrowserTempDir = t.TempDir()
	}
	ag := NewAgentServer(cfg)
	ts := httptest.NewServer(ag.Handler())
	t.Cleanup(func() {
		ts.Close()
		ag.Close()
	})
	return ag, ts
}

func decodeJSON(t *testing.T, r io.Reader) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.NewDecoder(r).Decode(&out); err != nil {
		t.Fatalf("failed decoding JSON: %v", err)
	}
	return out
}

func postForm(t *testing.T, baseURL, path string, vals url.Values) (*http.Response, map[string]any) {
	t.Helper()
	resp, err := http.PostForm(baseURL+path, vals)
	if err != nil {
		t.Fatalf("POST %s failed: %v", path, err)
	}
	defer resp.Body.Close()
	return resp, decodeJSON(t, resp.Body)
}

func postMultipart(t *testing.T, baseURL, path string, fields map[string]string, fileField, fileName string, content []byte, fileFirst bool) (*http.Response, map[string]any) {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)

	writeFile := func() {
		if fileField == "" {
			return
		}
		fw, err := mw.CreateFormFile(fileField, fileName)
		if err != nil {
			t.Fatalf("CreateFormFile: %v", err)
		}
		if _, err := fw.Write(content); err != nil {
			t.Fatalf("write file part: %v", err)
		}
	}
	writeFields := func() {
		for k, v := range fields {
			if err := mw.WriteField(k, v); err != nil {
				t.Fatalf("WriteField(%s): %v", k, err)
			}
		}
	}

	if fileFirst {
		writeFile()
		writeFields()
	} else {
		writeFields()
		writeFile()
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart: %v", err)
	}

	req, err := http.NewRequest(http.MethodPost, baseURL+path, &body)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST multipart %s: %v", path, err)
	}
	defer resp.Body.Close()
	return resp, decodeJSON(t, resp.Body)
}

func TestRootAndUnknownRoutes(t *testing.T) {
	_, ts := newTestServer(t, Config{})

	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	js := decodeJSON(t, resp.Body)
	if js["message"] != "CAPE Agent!" {
		t.Fatalf("unexpected message: %v", js["message"])
	}
	if js["version"] != AgentVersion {
		t.Fatalf("expected version %s, got %v", AgentVersion, js["version"])
	}
	featuresRaw, ok := js["features"].([]any)
	if !ok {
		t.Fatalf("features not a slice: %T", js["features"])
	}
	featureSet := map[string]bool{}
	for _, f := range featuresRaw {
		featureSet[fmt.Sprint(f)] = true
	}
	for _, req := range []string{"execpy", "execute", "pinning", "logs", "largefile", "unicodepath", "subdir_upload"} {
		if !featureSet[req] {
			t.Errorf("missing expected feature %q", req)
		}
	}
	if featureSet["update"] {
		t.Errorf("update feature should be disabled by default")
	}

	// Unknown route must return 404, not match "/".
	resp404, err := http.Get(ts.URL + "/does-not-exist")
	if err != nil {
		t.Fatalf("GET unknown: %v", err)
	}
	defer resp404.Body.Close()
	if resp404.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown route, got %d", resp404.StatusCode)
	}
}

func TestSystemEnvironPathAndLogs(t *testing.T) {
	ag, ts := newTestServer(t, Config{})
	_, _ = ag.logOut.Write([]byte("hello stdout"))
	_, _ = ag.logErr.Write([]byte("hello stderr"))

	// /system
	resp, err := http.Get(ts.URL + "/system")
	if err != nil {
		t.Fatalf("GET /system: %v", err)
	}
	js := decodeJSON(t, resp.Body)
	resp.Body.Close()
	expectedSys := "Linux"
	if runtime.GOOS == "windows" {
		expectedSys = "Windows"
	} else if runtime.GOOS == "darwin" {
		expectedSys = "Darwin"
	}
	if js["system"] != expectedSys {
		t.Fatalf("expected system %q, got %v", expectedSys, js["system"])
	}

	// /environ
	resp, err = http.Get(ts.URL + "/environ")
	if err != nil {
		t.Fatalf("GET /environ: %v", err)
	}
	js = decodeJSON(t, resp.Body)
	resp.Body.Close()
	if _, ok := js["environ"].(map[string]any); !ok {
		t.Fatalf("expected environ map, got %T", js["environ"])
	}

	// /path
	resp, err = http.Get(ts.URL + "/path")
	if err != nil {
		t.Fatalf("GET /path: %v", err)
	}
	js = decodeJSON(t, resp.Body)
	resp.Body.Close()
	if fp, _ := js["filepath"].(string); fp == "" {
		t.Fatalf("expected non-empty filepath")
	}

	// /logs (non-verbose)
	resp, err = http.Get(ts.URL + "/logs")
	if err != nil {
		t.Fatalf("GET /logs: %v", err)
	}
	js = decodeJSON(t, resp.Body)
	resp.Body.Close()
	if js["stdout"] != "hello stdout" || js["stderr"] != "hello stderr" {
		t.Fatalf("unexpected logs: %v", js)
	}

	// /logs (verbose)
	_, tsVerbose := newTestServer(t, Config{Verbose: true})
	resp, err = http.Get(tsVerbose.URL + "/logs")
	if err != nil {
		t.Fatalf("GET /logs verbose: %v", err)
	}
	js = decodeJSON(t, resp.Body)
	resp.Body.Close()
	if js["stdout"] != "verbose mode, stdout not saved" {
		t.Fatalf("unexpected verbose logs: %v", js)
	}
}

func TestLogBufferBounded(t *testing.T) {
	lb := NewLogBuffer(10)
	_, _ = lb.Write([]byte("123456"))
	_, _ = lb.Write([]byte("7890abcd"))
	if got := lb.String(); got != "567890abcd" {
		t.Fatalf("expected bounded tail '567890abcd', got %q", got)
	}
}

func TestStatusParsingAndValidation(t *testing.T) {
	_, ts := newTestServer(t, Config{})

	// Numeric status "5" -> exception
	resp, _ := postForm(t, ts.URL, "/status", url.Values{"status": {"5"}, "description": {"boom"}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for numeric status, got %d", resp.StatusCode)
	}
	getResp, err := http.Get(ts.URL + "/status")
	if err != nil {
		t.Fatalf("GET /status: %v", err)
	}
	js := decodeJSON(t, getResp.Body)
	getResp.Body.Close()
	if js["status"] != "exception" || js["description"] != "boom" {
		t.Fatalf("unexpected status: %v", js)
	}

	// Invalid status -> 400 exact message
	for _, bad := range []string{"", "bogus", "99"} {
		resp, js = postForm(t, ts.URL, "/status", url.Values{"status": {bad}})
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status=%q: expected 400, got %d", bad, resp.StatusCode)
		}
		if js["message"] != "No valid status has been provided" {
			t.Fatalf("status=%q: unexpected error message %v", bad, js["message"])
		}
	}
}

func TestStoreStreamingSubdirAndTruncatedMultipart(t *testing.T) {
	_, ts := newTestServer(t, Config{})
	tmp := t.TempDir()

	// 1. Nested directory auto-creation (subdir_upload) + file-before-field order + >2 MiB binary payload
	block := []byte("#!/bin/sh\r\necho start\npayload\r\x00\xff--not-a-boundary\r\n")
	var payload []byte
	for len(payload) < 2200*1024 {
		payload = append(payload, block...)
	}
	payload = append(payload[:2200*1024], '\r')

	dst := filepath.Join(tmp, "42", "nested", "sample.bin")
	resp, js := postMultipart(t, ts.URL, "/store", map[string]string{"filepath": dst}, "file", "sample.bin", payload, true)
	if resp.StatusCode != http.StatusOK || js["message"] != "Successfully stored file" {
		t.Fatalf("store failed: code=%d js=%v", resp.StatusCode, js)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("stored payload mismatch: got %d bytes, want %d bytes", len(got), len(payload))
	}

	// 2. Missing file via urlencoded form -> 400 "No file has been provided"
	resp, js = postForm(t, ts.URL, "/store", url.Values{"filepath": {filepath.Join(tmp, "missing.bin")}})
	if resp.StatusCode != http.StatusBadRequest || js["message"] != "No file has been provided" {
		t.Fatalf("expected 400 missing file, got code=%d js=%v", resp.StatusCode, js)
	}

	// 3. Directory target (trailing separator) -> 500
	dirTarget := filepath.Join(tmp, "as_dir") + string(os.PathSeparator)
	resp, js = postMultipart(t, ts.URL, "/store", map[string]string{"filepath": dirTarget}, "file", "a.txt", []byte("hi"), false)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 for dir target, got %d (%v)", resp.StatusCode, js)
	}

	// 4. Truncated multipart body -> 400 and no partial file written
	truncDst := filepath.Join(tmp, "truncated.bin")
	boundary := "----capeTestBoundary9911"
	partialBody := fmt.Sprintf(
		"--%s\r\nContent-Disposition: form-data; name=\"filepath\"\r\n\r\n%s\r\n--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"sample.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n%s",
		boundary, truncDst, boundary, strings.Repeat("A", 4096),
	)
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/store", strings.NewReader(partialBody))
	req.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
	truncResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST truncated: %v", err)
	}
	truncResp.Body.Close()
	if truncResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for truncated multipart, got %d", truncResp.StatusCode)
	}
	if _, err := os.Stat(truncDst); !os.IsNotExist(err) {
		t.Fatalf("truncated upload must not create destination file")
	}
}

func TestRetrieveRawBase64AndStreaming(t *testing.T) {
	_, ts := newTestServer(t, Config{})
	tmp := t.TempDir()
	fpath := filepath.Join(tmp, "data.log")
	if err := os.WriteFile(fpath, []byte("line1\nline2\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// Raw
	resp, err := http.PostForm(ts.URL+"/retrieve", url.Values{"filepath": {fpath}})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(raw) != "line1\nline2\n" {
		t.Fatalf("unexpected raw retrieve: %d %q", resp.StatusCode, string(raw))
	}

	// Base64
	resp, err = http.PostForm(ts.URL+"/retrieve", url.Values{"filepath": {fpath}, "encoding": {"base64"}})
	if err != nil {
		t.Fatal(err)
	}
	b64, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	dec, err := base64.StdEncoding.DecodeString(string(b64))
	if err != nil || string(dec) != "line1\nline2\n" {
		t.Fatalf("unexpected base64 retrieve: err=%v dec=%q", err, string(dec))
	}

	// Directory returns 404
	resp, err = http.PostForm(ts.URL+"/retrieve", url.Values{"filepath": {tmp}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for directory retrieve, got %d", resp.StatusCode)
	}

	// Streaming (tail -f)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/retrieve", strings.NewReader(url.Values{
		"filepath":  {fpath},
		"streaming": {"1"},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	sresp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer sresp.Body.Close()

	go func() {
		time.Sleep(150 * time.Millisecond)
		f, err := os.OpenFile(fpath, os.O_WRONLY|os.O_APPEND, 0644)
		if err == nil {
			_, _ = f.WriteString("line3\n")
			_ = f.Close()
		}
	}()

	var collected strings.Builder
	buf := make([]byte, 256)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(collected.String(), "line3\n") {
		n, rerr := sresp.Body.Read(buf)
		if n > 0 {
			collected.Write(buf[:n])
		}
		if rerr != nil {
			break
		}
	}
	cancel()
	if !strings.Contains(collected.String(), "line3\n") {
		t.Fatalf("streaming retrieve did not receive appended line: got %q", collected.String())
	}
}

func TestExtractZeroModeLeadingSlashAndZipSlip(t *testing.T) {
	_, ts := newTestServer(t, Config{})
	tmp := t.TempDir()

	// Build a zip with:
	// - zero external permissions (like Python ZipFile.writestr)
	// - leading slash path (like GuestManager.analyzer_zipfile)
	// - ZipSlip attempt
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)

	addEntry := func(name, content string, zeroMode bool) {
		hdr := &zip.FileHeader{Name: name, Method: zip.Deflate}
		if zeroMode {
			hdr.ExternalAttrs = 0
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(content))
	}

	addEntry("sub/file.txt", "hello-zero-mode", true)
	addEntry("/lib/api/mod.py", "print('ok')", true)
	addEntry("../../escaped.txt", "evil", false)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(tmp, "out")
	resp, js := postMultipart(t, ts.URL, "/extract", map[string]string{"dirpath": dest}, "zipfile", "analyzer.zip", zbuf.Bytes(), false)
	if resp.StatusCode != 200 || js["message"] != "Successfully extracted zip file" {
		t.Fatalf("extract failed: %d %v", resp.StatusCode, js)
	}

	// Verify mode-0 file is readable
	b, err := os.ReadFile(filepath.Join(dest, "sub", "file.txt"))
	if err != nil || string(b) != "hello-zero-mode" {
		t.Fatalf("zero-mode file unreadable or wrong: err=%v content=%q", err, string(b))
	}

	// Verify leading-slash entry extracted inside dest
	b, err = os.ReadFile(filepath.Join(dest, "lib", "api", "mod.py"))
	if err != nil || string(b) != "print('ok')" {
		t.Fatalf("leading-slash entry failed: err=%v content=%q", err, string(b))
	}

	// Verify ZipSlip did NOT write outside dest
	if _, err := os.Stat(filepath.Join(filepath.Dir(tmp), "escaped.txt")); !os.IsNotExist(err) {
		t.Fatalf("ZipSlip entry escaped destination")
	}

	// Verify safeZipTarget works on root paths ("/" and "C:\\")
	if target, ok := safeZipTarget(filepath.Clean(string(os.PathSeparator)), "analyzer.py"); !ok || !strings.HasSuffix(target, "analyzer.py") {
		t.Fatalf("safeZipTarget failed on root path: ok=%v target=%q", ok, target)
	}
	if _, ok := safeZipTarget(dest, "../outside.txt"); ok {
		t.Fatalf("safeZipTarget allowed traversal")
	}
}

func TestRemoveFileDirReadOnlyAndMissing(t *testing.T) {
	_, ts := newTestServer(t, Config{})
	tmp := t.TempDir()

	// Missing path -> 404
	resp, js := postForm(t, ts.URL, "/remove", url.Values{"path": {filepath.Join(tmp, "nope")}})
	if resp.StatusCode != http.StatusNotFound || js["message"] != "Path provided does not exist" {
		t.Fatalf("expected 404 for missing path, got %d %v", resp.StatusCode, js)
	}

	// Read-only file inside subdir
	sub := filepath.Join(tmp, "rodir")
	if err := os.MkdirAll(sub, 0755); err != nil {
		t.Fatal(err)
	}
	roFile := filepath.Join(sub, "ro.txt")
	if err := os.WriteFile(roFile, []byte("locked"), 0444); err != nil {
		t.Fatal(err)
	}
	resp, js = postForm(t, ts.URL, "/remove", url.Values{"path": {roFile}})
	if resp.StatusCode != 200 || js["message"] != "Successfully deleted file" {
		t.Fatalf("delete file failed: %d %v", resp.StatusCode, js)
	}

	resp, js = postForm(t, ts.URL, "/remove", url.Values{"path": {sub}})
	if resp.StatusCode != 200 || js["message"] != "Successfully deleted directory" {
		t.Fatalf("delete dir failed: %d %v", resp.StatusCode, js)
	}
}

func TestPinningAndLoopbackExemptions(t *testing.T) {
	ag := NewAgentServer(Config{
		AuthToken:      "secret-token",
		BrowserTempDir: t.TempDir(),
	})
	defer ag.Close()
	handler := ag.Handler()

	doReq := func(method, path, remoteAddr, auth string, form url.Values) *httptest.ResponseRecorder {
		var body io.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		}
		req := httptest.NewRequest(method, "http://agent:8000"+path, body)
		req.RemoteAddr = remoteAddr
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		return rr
	}

	// 1. Unauthenticated host call rejected when AuthToken is set
	if rr := doReq(http.MethodGet, "/", "192.168.122.1:50000", "", nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without token, got %d", rr.Code)
	}

	// 2. Host pins agent with valid Bearer token
	if rr := doReq(http.MethodGet, "/pinning", "192.168.122.1:50000", "Bearer secret-token", nil); rr.Code != http.StatusOK {
		t.Fatalf("pinning failed: %d %s", rr.Code, rr.Body.String())
	}
	// Second pinning fails with 500
	if rr := doReq(http.MethodGet, "/pinning", "192.168.122.1:50001", "Bearer secret-token", nil); rr.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on duplicate pinning, got %d", rr.Code)
	}

	// 3. Another VM IP is rejected
	if rr := doReq(http.MethodGet, "/status", "192.168.122.99:40000", "Bearer secret-token", nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for foreign IP, got %d", rr.Code)
	}

	// 4. Loopback IPv4 & IPv6 POST /status and POST /browser_extension MUST succeed even when pinned + auth enabled
	for _, loopAddr := range []string{"127.0.0.1:41234", "[::1]:41234"} {
		if rr := doReq(http.MethodPost, "/status", loopAddr, "", url.Values{"status": {"complete"}, "description": {"done"}}); rr.Code != http.StatusOK {
			t.Fatalf("loopback %s POST /status must succeed post-pinning, got %d (%s)", loopAddr, rr.Code, rr.Body.String())
		}
		if rr := doReq(http.MethodPost, "/browser_extension", loopAddr, "", url.Values{"networkData": {`[{"url":"http://example.com"}]`}}); rr.Code != http.StatusOK {
			t.Fatalf("loopback %s POST /browser_extension must succeed post-pinning, got %d (%s)", loopAddr, rr.Code, rr.Body.String())
		}
		// Loopback GET /environ and POST /execute must still be blocked post-pinning
		if rr := doReq(http.MethodGet, "/environ", loopAddr, "", nil); rr.Code != http.StatusForbidden {
			t.Fatalf("loopback %s GET /environ must be blocked post-pinning, got %d", loopAddr, rr.Code)
		}
		if rr := doReq(http.MethodPost, "/execute", loopAddr, "", url.Values{"command": {"date"}}); rr.Code != http.StatusForbidden {
			t.Fatalf("loopback %s POST /execute must be blocked post-pinning, got %d", loopAddr, rr.Code)
		}
	}
}

func TestTaskTokenRequiredForPostStatus(t *testing.T) {
	ag := NewAgentServer(Config{})
	defer ag.Close()
	handler := ag.Handler()

	doReq := func(method, path, remoteAddr, token string, form url.Values) *httptest.ResponseRecorder {
		var body io.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		}
		req := httptest.NewRequest(method, "http://agent:8000"+path, body)
		req.RemoteAddr = remoteAddr
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if token != "" {
			req.Header.Set("X-CAPE-Auth-Token", token)
		}
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		return rr
	}
	form := url.Values{"status": {"complete"}, "description": {"done"}}
	// Random, so the /environ check can't match something already in the process environment.
	taskToken := randomASCIILetters(32)

	if rr := doReq(http.MethodGet, "/pinning", "192.168.122.1:50000", taskToken, nil); rr.Code != http.StatusOK {
		t.Fatalf("pinning failed: %d %s", rr.Code, rr.Body.String())
	}
	for _, tok := range []string{"", "wrong"} {
		if rr := doReq(http.MethodPost, "/status", "127.0.0.1:41234", tok, form); rr.Code != http.StatusForbidden {
			t.Fatalf("POST /status with token %q must be refused, got %d", tok, rr.Code)
		}
	}
	if rr := doReq(http.MethodGet, "/environ", "192.168.122.1:50000", "", nil); strings.Contains(rr.Body.String(), taskToken) {
		t.Fatal("task token leaked into /environ")
	}
	if rr := doReq(http.MethodPost, "/status", "127.0.0.1:41234", taskToken, form); rr.Code != http.StatusOK {
		t.Fatalf("POST /status with the task token must succeed, got %d (%s)", rr.Code, rr.Body.String())
	}
}

func TestBrowserExtensionAtomicAndRecreate(t *testing.T) {
	extRoot := t.TempDir()
	ag, ts := newTestServer(t, Config{BrowserTempDir: extRoot})

	// Send via multipart/form-data (exact format of extra/browser_extension/background.js FormData)
	payload := `[{"url":"http://example.com/café","method":"GET"}]`
	resp, js := postMultipart(t, ts.URL, "/browser_extension", map[string]string{"networkData": payload}, "", "", nil, false)
	if resp.StatusCode != 200 || js["message"] != "OK" {
		t.Fatalf("browser_extension failed: %d %v", resp.StatusCode, js)
	}

	ag.browserMu.Lock()
	firstPath := ag.browserExtPath
	ag.browserMu.Unlock()

	base := filepath.Base(firstPath)
	if !strings.HasPrefix(base, "bext_") || !strings.HasSuffix(base, ".json") || len(base) != len("bext_")+11+len(".json") {
		t.Fatalf("unexpected browser extension filename %q", base)
	}
	content, err := os.ReadFile(firstPath)
	if err != nil || string(content) != payload {
		t.Fatalf("unexpected content: err=%v content=%q", err, string(content))
	}

	// Delete parent dir and verify recreation
	if err := os.RemoveAll(filepath.Dir(firstPath)); err != nil {
		t.Fatal(err)
	}
	resp, _ = postForm(t, ts.URL, "/browser_extension", url.Values{"networkData": {"[2]"}})
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200 after dir deletion, got %d", resp.StatusCode)
	}
	ag.browserMu.Lock()
	secondPath := ag.browserExtPath
	ag.browserMu.Unlock()
	if secondPath == firstPath {
		t.Fatalf("expected new path after deleted dir")
	}
	content, err = os.ReadFile(secondPath)
	if err != nil || string(content) != "[2]" {
		t.Fatalf("unexpected recreated content: err=%v content=%q", err, string(content))
	}
}

func TestExecuteLocalhostRestrictionShellAndNoStatusClobber(t *testing.T) {
	ag := NewAgentServer(Config{BrowserTempDir: t.TempDir()})
	defer ag.Close()
	handler := ag.Handler()

	// Localhost disallowed command -> 500
	req := httptest.NewRequest(http.MethodPost, "http://agent:8000/execute", strings.NewReader(url.Values{"command": {"ls"}}.Encode()))
	req.RemoteAddr = "127.0.0.1:50000"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 for localhost disallowed execute, got %d", rr.Code)
	}

	// Remote host shell execution with non-zero exit returns 200 (not 500) and status=running (not complete)
	shellCmd := "echo out_ok && echo err_ok 1>&2 && exit 3"
	if runtime.GOOS == "windows" {
		shellCmd = "echo out_ok & echo err_ok 1>&2 & exit /b 3"
	}
	req = httptest.NewRequest(http.MethodPost, "http://agent:8000/execute", strings.NewReader(url.Values{
		"command": {shellCmd},
		"shell":   {"1"},
	}.Encode()))
	req.RemoteAddr = "192.168.122.1:50000"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for non-zero sync /execute, got %d (%s)", rr.Code, rr.Body.String())
	}
	js := decodeJSON(t, rr.Body)
	if !strings.Contains(fmt.Sprint(js["stdout"]), "out_ok") || !strings.Contains(fmt.Sprint(js["stderr"]), "err_ok") {
		t.Fatalf("unexpected execute output: %v", js)
	}
	ag.stateMu.Lock()
	st := ag.state.status
	ag.stateMu.Unlock()
	if st != StatusRunning {
		t.Fatalf("expected status=running after /execute, got %q", st)
	}
}

func TestSplitCommandWindowsAndPOSIX(t *testing.T) {
	winParts, err := splitWindowsCommand(`C:\Python314\python.exe "C:\Program Files\My App\script.py" --flag "a \"b\""`)
	if err != nil {
		t.Fatalf("splitWindowsCommand error: %v", err)
	}
	wantWin := []string{`C:\Python314\python.exe`, `C:\Program Files\My App\script.py`, `--flag`, `a "b"`}
	if strings.Join(winParts, "|") != strings.Join(wantWin, "|") {
		t.Fatalf("splitWindowsCommand got %q, want %q", winParts, wantWin)
	}

	posixParts, err := splitPOSIXCommand(`/usr/bin/python3 '/tmp/my script.py' "arg with \"quotes\""`)
	if err != nil {
		t.Fatalf("splitPOSIXCommand error: %v", err)
	}
	wantPosix := []string{`/usr/bin/python3`, `/tmp/my script.py`, `arg with "quotes"`}
	if strings.Join(posixParts, "|") != strings.Join(wantPosix, "|") {
		t.Fatalf("splitPOSIXCommand got %q, want %q", posixParts, wantPosix)
	}
}

func TestExecPyDirectChildAndAsyncOverride(t *testing.T) {
	ag, ts := newTestServer(t, Config{})
	if _, err := ag.resolvePython(); err != nil {
		t.Skipf("python >= 3.6 not available in test environment: %v", err)
	}

	tmp := t.TempDir()

	// 1. Verify direct parent-child PPID (no intermediate shim/grandchild)
	ppidScript := filepath.Join(tmp, "check_ppid.py")
	if err := os.WriteFile(ppidScript, []byte("import os; print(os.getppid())\n"), 0644); err != nil {
		t.Fatal(err)
	}
	resp, js := postForm(t, ts.URL, "/execpy", url.Values{"filepath": {ppidScript}})
	if resp.StatusCode != 200 {
		t.Fatalf("sync execpy failed: %d %v", resp.StatusCode, js)
	}
	if gotPPID := strings.TrimSpace(fmt.Sprint(js["stdout"])); gotPPID != fmt.Sprintf("%d", os.Getpid()) {
		t.Fatalf("execpy child PPID=%s, want agent PID=%d (must be direct child)", gotPPID, os.Getpid())
	}

	// 2. Async lifecycle + manual terminal status override race test
	sleepScript := filepath.Join(tmp, "sleep_exit.py")
	if err := os.WriteFile(sleepScript, []byte("import time, sys; time.sleep(0.4); sys.exit(2)\n"), 0644); err != nil {
		t.Fatal(err)
	}
	resp, js = postForm(t, ts.URL, "/execpy", url.Values{"filepath": {sleepScript}, "async": {"1"}})
	if resp.StatusCode != 200 || js["message"] != "Successfully spawned command" {
		t.Fatalf("async execpy failed: %d %v", resp.StatusCode, js)
	}
	if pid, ok := js["process_id"].(float64); !ok || pid <= 0 {
		t.Fatalf("expected positive process_id, got %v", js["process_id"])
	}

	// Concurrent GET /status + terminal POST /status override (exercised under -race)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			r, err := http.Get(ts.URL + "/status")
			if err == nil {
				r.Body.Close()
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	go func() {
		defer wg.Done()
		time.Sleep(50 * time.Millisecond)
		postForm(t, ts.URL, "/status", url.Values{"status": {"complete"}, "description": {"manual-override"}})
	}()
	wg.Wait()

	// Wait past child's exit(2) and verify waiter goroutine did NOT overwrite manual "complete"
	time.Sleep(600 * time.Millisecond)
	getResp, err := http.Get(ts.URL + "/status")
	if err != nil {
		t.Fatal(err)
	}
	statusJS := decodeJSON(t, getResp.Body)
	getResp.Body.Close()
	if statusJS["status"] != "complete" || statusJS["description"] != "manual-override" {
		t.Fatalf("waiter goroutine clobbered manual terminal status: %v", statusJS)
	}
}

func TestKillShutdownAndCLIArgs(t *testing.T) {
	var called atomic.Bool
	_, ts := newTestServer(t, Config{
		ShutdownFn: func() { called.Store(true) },
	})

	resp, err := http.Get(ts.URL + "/kill")
	if err != nil {
		t.Fatal(err)
	}
	js := decodeJSON(t, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || js["message"] != "Quit the CAPE Agent" {
		t.Fatalf("unexpected /kill response: %d %v", resp.StatusCode, js)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !called.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !called.Load() {
		t.Fatalf("ShutdownFn was not triggered by /kill")
	}

	// CLI positional + flag parsing
	cfg, err := parseCLIArgs([]string{"-v", "-python", "/usr/bin/python3", "127.0.0.1", "8123"})
	if err != nil {
		t.Fatalf("parseCLIArgs failed: %v", err)
	}
	if cfg.Host != "127.0.0.1" || cfg.Port != 8123 || !cfg.Verbose || cfg.PythonPath != "/usr/bin/python3" {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}
}

func TestUpdateOptInAndHashCheck(t *testing.T) {
	// Default disabled -> 404
	_, tsOff := newTestServer(t, Config{})
	resp, _ := postMultipart(t, tsOff.URL, "/update", nil, "file", "agent.bin", []byte("fake"), false)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when /update disabled, got %d", resp.StatusCode)
	}

	// Enabled with wrong sha256 -> 400
	_, tsOn := newTestServer(t, Config{EnableUpdate: true})
	resp, js := postMultipart(t, tsOn.URL, "/update", map[string]string{"sha256": "deadbeef"}, "file", "agent.bin", []byte("fake"), false)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(fmt.Sprint(js["message"]), "SHA256") {
		t.Fatalf("expected 400 SHA256 mismatch, got %d %v", resp.StatusCode, js)
	}
}

func TestMutexUnsupportedOnNonWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("covered by platform_windows_test.go")
	}
	_, ts := newTestServer(t, Config{})

	for _, method := range []string{http.MethodPost, http.MethodDelete} {
		req, _ := http.NewRequest(method, ts.URL+"/mutex", strings.NewReader(url.Values{"mutex": {"test_mtx"}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		js := decodeJSON(t, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(fmt.Sprint(js["message"]), "not supported") {
			t.Fatalf("%s /mutex: expected 400 unsupported, got %d %v", method, resp.StatusCode, js)
		}
	}
}
