//go:build windows

package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

var procCreateMutexWTest = kernel32.NewProc("CreateMutexW")

func TestWindowsMutexAcquireHoldAndReleaseAcrossRequests(t *testing.T) {
	_, ts := newTestServer(t, Config{})

	// Include a backslash in the mutex name to verify proper JSON escaping.
	mutexName := fmt.Sprintf(`Local\CapeGoAgentTest_%d`, syscall.Getpid())
	namePtr, err := syscall.UTF16PtrFromString(mutexName)
	if err != nil {
		t.Fatal(err)
	}
	// Create unowned mutex (bInitialOwner = 0) so the agent can acquire and release it.
	h, _, callErr := procCreateMutexWTest.Call(0, 0, uintptr(unsafe.Pointer(namePtr)))
	if h == 0 {
		t.Fatalf("CreateMutexW failed: %v", callErr)
	}
	defer syscall.CloseHandle(syscall.Handle(h))

	// 1. Nonexistent mutex -> 404
	resp, js := postForm(t, ts.URL, "/mutex", url.Values{"mutex": {mutexName + "_missing"}})
	if resp.StatusCode != http.StatusNotFound || js["message"] != "mutex not found" {
		t.Fatalf("expected 404 mutex not found, got %d %v", resp.StatusCode, js)
	}

	// 2. POST /mutex acquires -> 201 with valid JSON containing the backslash name
	resp, js = postForm(t, ts.URL, "/mutex", url.Values{"mutex": {mutexName}})
	if resp.StatusCode != http.StatusCreated || js["message"] != "got mutex: "+mutexName {
		t.Fatalf("expected 201 got mutex, got %d %v", resp.StatusCode, js)
	}

	// 3. Second POST /mutex -> 200 already held
	resp, js = postForm(t, ts.URL, "/mutex", url.Values{"mutex": {mutexName}})
	if resp.StatusCode != http.StatusOK || js["message"] != "have mutex: "+mutexName {
		t.Fatalf("expected 200 have mutex, got %d %v", resp.StatusCode, js)
	}

	// 4. DELETE /mutex via form body releases cleanly on the same owning OS thread -> 200
	req, _ := http.NewRequest(http.MethodDelete, ts.URL+"/mutex", strings.NewReader(url.Values{"mutex": {mutexName}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	delResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	delJS := decodeJSON(t, delResp.Body)
	delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK || delJS["message"] != "released mutex: "+mutexName {
		t.Fatalf("expected 200 released mutex, got %d %v", delResp.StatusCode, delJS)
	}

	// 5. Second DELETE /mutex -> 404
	req2, _ := http.NewRequest(http.MethodDelete, ts.URL+"/mutex", strings.NewReader(url.Values{"mutex": {mutexName}}.Encode()))
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	delResp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	delResp2.Body.Close()
	if delResp2.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on second delete, got %d", delResp2.StatusCode)
	}
}
