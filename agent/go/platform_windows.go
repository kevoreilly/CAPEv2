//go:build windows

package main

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

var (
	kernel32                = syscall.NewLazyDLL("kernel32.dll")
	procOpenMutexW          = kernel32.NewProc("OpenMutexW")
	procReleaseMutex        = kernel32.NewProc("ReleaseMutex")
	procWaitForSingleObject = kernel32.NewProc("WaitForSingleObject")

	shell32           = syscall.NewLazyDLL("shell32.dll")
	procIsUserAnAdmin = shell32.NewProc("IsUserAnAdmin")

	advapi32         = syscall.NewLazyDLL("advapi32.dll")
	procRegEnumKeyEx = advapi32.NewProc("RegEnumKeyExW")
)

const (
	SYNCHRONIZE           = 0x00100000
	WAIT_ABANDONED        = 0x00000080
	WAIT_OBJECT_0         = 0x00000000
	WAIT_TIMEOUT          = 0x00000102
	WAIT_FAILED           = 0xFFFFFFFF
	ERROR_FILE_NOT_FOUND  = 2
	ERROR_NOT_SAME_DEVICE = 17
	ERROR_NO_MORE_ITEMS   = 259
	MUTEX_TIMEOUT_MS      = 500
	CREATE_NO_WINDOW      = 0x08000000
)

func IsAdmin() bool {
	ret, _, _ := procIsUserAnAdmin.Call()
	return ret != 0
}

func ApplyMkdtempPermissions(path string) {
	cmd := exec.Command("icacls", path, "/inheritance:e", "/grant", "*S-1-5-32-545:(OI)(CI)(RX)")
	configureHiddenCmd(cmd)
	_ = cmd.Run()
}

func configureHiddenCmd(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
	cmd.SysProcAttr.CreationFlags |= CREATE_NO_WINDOW
}

func newShellCommand(command string) *exec.Cmd {
	comspec := os.Getenv("COMSPEC")
	if comspec == "" {
		comspec = "cmd.exe"
	}
	cmd := exec.Command(comspec)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: CREATE_NO_WINDOW,
		CmdLine:       comspec + " /C " + command,
	}
	return cmd
}

func replaceFile(src, dst string) error {
	return os.Rename(src, dst)
}

func isCrossDeviceError(err error) bool {
	return errors.Is(err, syscall.Errno(ERROR_NOT_SAME_DEVICE))
}

func applyDefaultFileMode(_ string) {
	// Windows ACLs govern default file permissions.
}

func makeWritable(path string) error {
	ptr, err := syscall.UTF16PtrFromString(path)
	if err == nil {
		if attrs, attrErr := syscall.GetFileAttributes(ptr); attrErr == nil {
			if attrs&syscall.FILE_ATTRIBUTE_READONLY != 0 {
				_ = syscall.SetFileAttributes(ptr, attrs&^syscall.FILE_ATTRIBUTE_READONLY)
			}
		}
	}
	return os.Chmod(path, 0666)
}

func discoverPlatformPythons() []string {
	var candidates []string

	// Prefer standard PATH entries first (excluding broken WindowsApps stubs automatically via probe).
	candidates = append(candidates, "python.exe", "python3.exe", "py.exe")

	// PEP 514 registry discovery (HKCU + HKLM native + WOW6432Node).
	candidates = append(candidates, discoverRegistryPythons()...)

	// Common filesystem installation locations (newest first).
	var patterns []string
	if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
		patterns = append(patterns, filepath.Join(localAppData, "Programs", "Python", "Python3*", "python.exe"))
	}
	if progFiles := os.Getenv("ProgramFiles"); progFiles != "" {
		patterns = append(patterns, filepath.Join(progFiles, "Python3*", "python.exe"))
	}
	if progFiles86 := os.Getenv("ProgramFiles(x86)"); progFiles86 != "" {
		patterns = append(patterns, filepath.Join(progFiles86, "Python3*", "python.exe"))
	}
	sysDrive := os.Getenv("SystemDrive")
	if sysDrive == "" {
		sysDrive = "C:"
	}
	patterns = append(patterns, filepath.Join(sysDrive+`\`, "Python3*", "python.exe"))

	var globMatches []string
	for _, pattern := range patterns {
		matches, err := filepath.Glob(pattern)
		if err == nil {
			globMatches = append(globMatches, matches...)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(globMatches)))
	candidates = append(candidates, globMatches...)

	return candidates
}

func discoverRegistryPythons() []string {
	type regRoot struct {
		root syscall.Handle
		path string
	}
	roots := []regRoot{
		{syscall.HKEY_CURRENT_USER, `SOFTWARE\Python\PythonCore`},
		{syscall.HKEY_LOCAL_MACHINE, `SOFTWARE\Python\PythonCore`},
		{syscall.HKEY_LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Python\PythonCore`},
	}

	var found []string
	for _, rr := range roots {
		var hKey syscall.Handle
		subPtr, err := syscall.UTF16PtrFromString(rr.path)
		if err != nil {
			continue
		}
		if err := syscall.RegOpenKeyEx(rr.root, subPtr, 0, syscall.KEY_READ, &hKey); err != nil {
			continue
		}

		var versions []string
		for idx := uint32(0); ; idx++ {
			nameBuf := make([]uint16, 256)
			nameLen := uint32(len(nameBuf))
			ret, _, _ := procRegEnumKeyEx.Call(
				uintptr(hKey),
				uintptr(idx),
				uintptr(unsafe.Pointer(&nameBuf[0])),
				uintptr(unsafe.Pointer(&nameLen)),
				0, 0, 0, 0,
			)
			if ret == ERROR_NO_MORE_ITEMS {
				break
			}
			if ret != 0 {
				break
			}
			versions = append(versions, syscall.UTF16ToString(nameBuf[:nameLen]))
		}
		_ = syscall.RegCloseKey(hKey)

		sort.Sort(sort.Reverse(sort.StringSlice(versions)))
		for _, ver := range versions {
			if !strings.HasPrefix(ver, "3.") {
				continue
			}
			installPathKey := rr.path + `\` + ver + `\InstallPath`
			if exe := readRegString(rr.root, installPathKey, "ExecutablePath"); exe != "" {
				found = append(found, exe)
				continue
			}
			if dir := readRegString(rr.root, installPathKey, ""); dir != "" {
				found = append(found, filepath.Join(dir, "python.exe"))
			}
		}
	}
	return found
}

func readRegString(root syscall.Handle, subkey, valueName string) string {
	var hKey syscall.Handle
	subPtr, err := syscall.UTF16PtrFromString(subkey)
	if err != nil {
		return ""
	}
	if err := syscall.RegOpenKeyEx(root, subPtr, 0, syscall.KEY_READ, &hKey); err != nil {
		return ""
	}
	defer syscall.RegCloseKey(hKey)

	var valPtr *uint16
	if valueName != "" {
		valPtr, err = syscall.UTF16PtrFromString(valueName)
		if err != nil {
			return ""
		}
	}

	var typ uint32
	var bufLen uint32
	if err := syscall.RegQueryValueEx(hKey, valPtr, nil, &typ, nil, &bufLen); err != nil || bufLen == 0 {
		return ""
	}
	if typ != syscall.REG_SZ && typ != syscall.REG_EXPAND_SZ {
		return ""
	}
	buf := make([]uint16, (bufLen+1)/2)
	if err := syscall.RegQueryValueEx(hKey, valPtr, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &bufLen); err != nil {
		return ""
	}
	return strings.TrimSpace(syscall.UTF16ToString(buf))
}

// platformMutexManager abstracts platform-specific /mutex handling.
type platformMutexManager interface {
	HandleHTTP(w http.ResponseWriter, method, mutexName string)
	Close()
}

type mutexResult struct {
	code    int
	message string
}

type mutexRequest struct {
	method string
	name   string
	respCh chan mutexResult
}

// windowsMutexManager runs all Win32 mutex operations on a single goroutine
// locked to one OS thread via runtime.LockOSThread(). Win32 mutex ownership is
// thread-affine, so ReleaseMutex must execute on the same OS thread that called
// WaitForSingleObject.
type windowsMutexManager struct {
	startOnce sync.Once
	closeOnce sync.Once
	reqCh     chan mutexRequest
	doneCh    chan struct{}
	handles   map[string]syscall.Handle
}

func newPlatformMutexManager() platformMutexManager {
	return &windowsMutexManager{
		handles: make(map[string]syscall.Handle),
	}
}

func (m *windowsMutexManager) ensureStarted() {
	m.startOnce.Do(func() {
		m.reqCh = make(chan mutexRequest)
		m.doneCh = make(chan struct{})
		go m.runLoop()
	})
}

func (m *windowsMutexManager) runLoop() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer close(m.doneCh)

	for req := range m.reqCh {
		req.respCh <- m.process(req.method, req.name)
	}

	for name, h := range m.handles {
		_, _, _ = procReleaseMutex.Call(uintptr(h))
		_ = syscall.CloseHandle(h)
		delete(m.handles, name)
	}
}

func (m *windowsMutexManager) Close() {
	m.closeOnce.Do(func() {
		if m.reqCh != nil {
			close(m.reqCh)
			<-m.doneCh
		}
	})
}

func (m *windowsMutexManager) HandleHTTP(w http.ResponseWriter, method, mutexName string) {
	if mutexName == "" {
		jsonError(w, http.StatusBadRequest, "no mutex provided", nil)
		return
	}
	m.ensureStarted()

	respCh := make(chan mutexResult, 1)
	m.reqCh <- mutexRequest{
		method: method,
		name:   mutexName,
		respCh: respCh,
	}
	res := <-respCh
	if res.code >= 400 {
		jsonError(w, res.code, res.message, nil)
		return
	}
	jsonResponse(w, res.code, res.message, nil)
}

func (m *windowsMutexManager) process(method, mutexName string) mutexResult {
	switch method {
	case http.MethodPost:
		if _, exists := m.handles[mutexName]; exists {
			return mutexResult{
				code:    http.StatusOK,
				message: fmt.Sprintf("have mutex: %s", mutexName),
			}
		}

		namePtr, err := syscall.UTF16PtrFromString(mutexName)
		if err != nil {
			return mutexResult{
				code:    http.StatusBadRequest,
				message: fmt.Sprintf("invalid mutex name: %v", err),
			}
		}
		ret, _, callErr := procOpenMutexW.Call(
			uintptr(SYNCHRONIZE),
			0,
			uintptr(unsafe.Pointer(namePtr)),
		)
		if ret == 0 {
			if errors.Is(callErr, syscall.Errno(ERROR_FILE_NOT_FOUND)) {
				return mutexResult{code: http.StatusNotFound, message: "mutex not found"}
			}
			return mutexResult{
				code:    http.StatusInternalServerError,
				message: fmt.Sprintf("error accessing mutex: %v", callErr),
			}
		}
		h := syscall.Handle(ret)

		waitRet, _, waitErr := procWaitForSingleObject.Call(uintptr(h), uintptr(MUTEX_TIMEOUT_MS))
		switch waitRet {
		case WAIT_OBJECT_0, WAIT_ABANDONED:
			m.handles[mutexName] = h
			return mutexResult{
				code:    http.StatusCreated,
				message: fmt.Sprintf("got mutex: %s", mutexName),
			}
		case WAIT_TIMEOUT:
			_ = syscall.CloseHandle(h)
			return mutexResult{code: http.StatusRequestTimeout, message: "timeout waiting for mutex"}
		case WAIT_FAILED:
			_ = syscall.CloseHandle(h)
			return mutexResult{
				code:    http.StatusInternalServerError,
				message: fmt.Sprintf("failed waiting for mutex: %v", waitErr),
			}
		default:
			_ = syscall.CloseHandle(h)
			return mutexResult{
				code:    http.StatusInternalServerError,
				message: fmt.Sprintf("failed waiting for mutex: %d", waitRet),
			}
		}

	case http.MethodDelete:
		h, exists := m.handles[mutexName]
		if !exists {
			return mutexResult{
				code:    http.StatusNotFound,
				message: fmt.Sprintf("mutex does not exist: %s", mutexName),
			}
		}
		delete(m.handles, mutexName)

		ret, _, relErr := procReleaseMutex.Call(uintptr(h))
		_ = syscall.CloseHandle(h)
		if ret == 0 {
			return mutexResult{
				code:    http.StatusInternalServerError,
				message: fmt.Sprintf("failed releasing mutex: %v", relErr),
			}
		}
		return mutexResult{
			code:    http.StatusOK,
			message: fmt.Sprintf("released mutex: %s", mutexName),
		}

	default:
		return mutexResult{code: http.StatusNotFound, message: "Route not found"}
	}
}
