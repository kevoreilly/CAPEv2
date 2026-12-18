package main

import (
	"archive/zip"
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const streamCopyChunkSize = 1024 * 1024

type streamedUpload struct {
	fields   map[string]string
	filePath string
	fileSize int64
	hasFile  bool
}

func (u *streamedUpload) cleanup() {
	if u != nil && u.filePath != "" {
		_ = os.Remove(u.filePath)
		u.filePath = ""
	}
}

// parseStreamingUpload parses multipart/form-data directly to disk with O(1) RAM
// (rejecting truncated bodies before touching any target path), or falls back to
// application/x-www-form-urlencoded when no file is uploaded.
func parseStreamingUpload(r *http.Request, expectedFileField string) (*streamedUpload, error) {
	res := &streamedUpload{
		fields: make(map[string]string),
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

	if mediaType != "multipart/form-data" {
		if mediaType == "application/x-www-form-urlencoded" || mediaType == "" {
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
						res.fields[k] = v[len(v)-1]
					}
				}
			}
		}
		return res, nil
	}

	boundary := params["boundary"]
	if boundary == "" {
		return nil, fmt.Errorf("missing boundary in multipart/form-data Content-Type")
	}

	mr := multipart.NewReader(r.Body, boundary)
	copyBuf := make([]byte, streamCopyChunkSize)

	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			res.cleanup()
			return nil, fmt.Errorf("incomplete multipart/form-data body: %w", err)
		}

		name := part.FormName()
		filename := part.FileName()

		if name != "" && filename != "" && name == expectedFileField {
			if res.filePath != "" {
				_ = os.Remove(res.filePath)
				res.filePath = ""
				res.hasFile = false
			}

			tmpFile, err := os.CreateTemp("", "cape-part-*")
			if err != nil {
				_ = part.Close()
				res.cleanup()
				return nil, fmt.Errorf("error creating temp upload file: %w", err)
			}
			n, copyErr := io.CopyBuffer(tmpFile, part, copyBuf)
			closeErr := tmpFile.Close()
			_ = part.Close()
			if copyErr != nil || closeErr != nil {
				_ = os.Remove(tmpFile.Name())
				res.cleanup()
				if copyErr != nil {
					return nil, fmt.Errorf("incomplete multipart file part: %w", copyErr)
				}
				return nil, closeErr
			}
			res.filePath = tmpFile.Name()
			res.fileSize = n
			res.hasFile = true
			continue
		}

		if name != "" && filename == "" {
			b, readErr := io.ReadAll(io.LimitReader(part, maxSmallFormBytes))
			_ = part.Close()
			if readErr != nil {
				res.cleanup()
				return nil, fmt.Errorf("incomplete multipart form field: %w", readErr)
			}
			res.fields[name] = string(b)
			continue
		}

		// Drain any unrecognized parts so boundary integrity is verified.
		_, drainErr := io.CopyBuffer(io.Discard, part, copyBuf)
		_ = part.Close()
		if drainErr != nil {
			res.cleanup()
			return nil, fmt.Errorf("incomplete multipart part: %w", drainErr)
		}
	}

	return res, nil
}

func moveSpilledFile(srcPath, dstPath string) error {
	if err := replaceFile(srcPath, dstPath); err == nil {
		applyDefaultFileMode(dstPath)
		return nil
	} else if !isCrossDeviceError(err) {
		return err
	}

	// EXDEV fallback: copy to temp file in destination directory then atomically replace.
	dstDir := filepath.Dir(dstPath)
	tmpDst, err := os.CreateTemp(dstDir, ".cape-part-*")
	if err != nil {
		return err
	}
	tmpDstPath := tmpDst.Name()

	src, err := os.Open(srcPath)
	if err != nil {
		_ = tmpDst.Close()
		_ = os.Remove(tmpDstPath)
		return err
	}

	buf := make([]byte, streamCopyChunkSize)
	_, copyErr := io.CopyBuffer(tmpDst, src, buf)
	_ = src.Close()
	closeErr := tmpDst.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(tmpDstPath)
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	}

	if err := replaceFile(tmpDstPath, dstPath); err != nil {
		_ = os.Remove(tmpDstPath)
		return err
	}
	_ = os.Remove(srcPath)
	applyDefaultFileMode(dstPath)
	return nil
}

func (s *AgentServer) handleMkdir(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, http.StatusNotFound, "Route not found", nil)
		return
	}
	fields, err := parseFormFields(r)
	if err != nil {
		jsonError(w, http.StatusBadRequest, fmt.Sprintf("Invalid form data: %v", err), nil)
		return
	}
	dirpath := fields["dirpath"]
	if dirpath == "" {
		jsonError(w, http.StatusBadRequest, "No dirpath has been provided", nil)
		return
	}

	mode := os.FileMode(0777)
	if rawMode := strings.TrimSpace(fields["mode"]); rawMode != "" {
		parsed, err := strconv.ParseUint(rawMode, 0, 32)
		if err != nil {
			jsonError(w, http.StatusInternalServerError, "Error creating directory", map[string]any{
				"traceback": err.Error(),
			})
			return
		}
		mode = os.FileMode(parsed)
	}

	if err := os.MkdirAll(dirpath, mode); err != nil {
		s.logger.Printf("error creating dir %v", err)
		jsonError(w, http.StatusInternalServerError, "Error creating directory", map[string]any{
			"traceback": err.Error(),
		})
		return
	}

	jsonSuccess(w, "Successfully created directory", nil)
}

func (s *AgentServer) handleMktemp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		jsonError(w, http.StatusNotFound, "Route not found", nil)
		return
	}
	fields, err := parseFormFields(r)
	if err != nil {
		jsonError(w, http.StatusBadRequest, fmt.Sprintf("Invalid form data: %v", err), nil)
		return
	}

	suffix := fields["suffix"]
	prefix := fields["prefix"]
	dirpath := fields["dirpath"]

	f, err := os.CreateTemp(dirpath, prefix+"*"+suffix)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "Error creating temporary file", map[string]any{
			"traceback": err.Error(),
		})
		return
	}
	name := f.Name()
	_ = f.Close()

	jsonSuccess(w, "Successfully created temporary file", map[string]any{
		"filepath": name,
	})
}

func (s *AgentServer) handleMkdtemp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		jsonError(w, http.StatusNotFound, "Route not found", nil)
		return
	}
	fields, err := parseFormFields(r)
	if err != nil {
		jsonError(w, http.StatusBadRequest, fmt.Sprintf("Invalid form data: %v", err), nil)
		return
	}

	suffix := fields["suffix"]
	prefix := fields["prefix"]
	dirpath := fields["dirpath"]

	d, err := os.MkdirTemp(dirpath, prefix+"*"+suffix)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "Error creating temporary directory", map[string]any{
			"traceback": err.Error(),
		})
		return
	}

	ApplyMkdtempPermissions(d)

	jsonSuccess(w, "Successfully created temporary directory", map[string]any{
		"dirpath": d,
	})
}

func (s *AgentServer) handleStore(w http.ResponseWriter, r *http.Request) {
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

	dstPath := upload.fields["filepath"]
	if dstPath == "" {
		jsonError(w, http.StatusBadRequest, "No filepath has been provided", nil)
		return
	}
	if !upload.hasFile {
		jsonError(w, http.StatusBadRequest, "No file has been provided", nil)
		return
	}

	// Reject directory targets (e.g. paths ending with a trailing separator).
	if strings.HasSuffix(dstPath, "/") || strings.HasSuffix(dstPath, "\\") {
		jsonError(w, http.StatusInternalServerError, fmt.Sprintf("Error storing file: %s is a directory", dstPath), nil)
		return
	}

	parentDir := filepath.Dir(dstPath)
	if parentDir != "" && parentDir != "." {
		if err := os.MkdirAll(parentDir, 0777); err != nil {
			jsonError(w, http.StatusInternalServerError, fmt.Sprintf("Error storing file: %v", err), map[string]any{
				"traceback": err.Error(),
			})
			return
		}
	}

	if info, statErr := os.Stat(dstPath); statErr == nil && info.IsDir() {
		jsonError(w, http.StatusInternalServerError, fmt.Sprintf("Error storing file: %s is a directory", dstPath), nil)
		return
	}

	if err := moveSpilledFile(upload.filePath, dstPath); err != nil {
		jsonError(w, http.StatusInternalServerError, fmt.Sprintf("Error storing file: %v", err), map[string]any{
			"traceback": err.Error(),
		})
		return
	}
	upload.filePath = ""

	jsonSuccess(w, "Successfully stored file", nil)
}

func (s *AgentServer) handleRetrieve(w http.ResponseWriter, r *http.Request) {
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
		jsonError(w, http.StatusBadRequest, "No filepath has been provided", nil)
		return
	}

	info, err := os.Stat(filepathStr)
	if err != nil || info.IsDir() {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	f, err := os.Open(filepathStr)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	defer f.Close()

	encoding := fields["encoding"]
	streaming := fields["streaming"] == "1"

	if streaming {
		s.streamFileTail(w, r, f, filepathStr)
		return
	}

	if encoding == Base64Encoding {
		w.WriteHeader(http.StatusOK)
		enc := base64.NewEncoder(base64.StdEncoding, w)
		buf := make([]byte, streamCopyChunkSize)
		if _, err := io.CopyBuffer(enc, f, buf); err != nil {
			s.logger.Printf("Error reading file %s: %v", filepathStr, err)
		}
		_ = enc.Close()
		return
	}

	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	w.WriteHeader(http.StatusOK)
	buf := make([]byte, streamCopyChunkSize)
	if _, err := io.CopyBuffer(w, f, buf); err != nil {
		s.logger.Printf("Error reading file %s: %v", filepathStr, err)
	}
}

func (s *AgentServer) streamFileTail(w http.ResponseWriter, r *http.Request, f *os.File, path string) {
	w.WriteHeader(http.StatusOK)
	flusher, canFlush := w.(http.Flusher)
	if canFlush {
		flusher.Flush()
	}

	reader := bufio.NewReader(f)
	ctx := r.Context()

	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			if _, werr := w.Write(line); werr != nil {
				s.logger.Printf("Client disconnected while reading %s", path)
				return
			}
			if canFlush {
				flusher.Flush()
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				select {
				case <-ctx.Done():
					return
				case <-time.After(100 * time.Millisecond):
					continue
				}
			}
			s.logger.Printf("Error streaming file %s: %v", path, err)
			return
		}
	}
}

func extractZipFileEntry(zf *zip.File, targetPath string, copyBuf []byte) error {
	if zf.FileInfo().IsDir() {
		perm := zf.Mode().Perm()
		if perm == 0 {
			perm = 0755
		}
		return os.MkdirAll(targetPath, perm)
	}

	if err := os.MkdirAll(filepath.Dir(targetPath), 0755); err != nil {
		return err
	}

	perm := zf.Mode().Perm()
	if perm == 0 {
		perm = 0644
	}

	outFile, err := os.OpenFile(targetPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}

	rc, err := zf.Open()
	if err != nil {
		_ = outFile.Close()
		return err
	}

	_, copyErr := io.CopyBuffer(outFile, rc, copyBuf)
	rcErr := rc.Close()
	outErr := outFile.Close()
	if copyErr != nil {
		return copyErr
	}
	if rcErr != nil {
		return rcErr
	}
	return outErr
}

func safeZipTarget(cleanBase, memberName string) (string, bool) {
	normalized := strings.ReplaceAll(memberName, "\\", "/")
	normalized = strings.TrimLeft(normalized, "/")
	if normalized == "" {
		return cleanBase, true
	}

	targetPath := filepath.Join(cleanBase, filepath.FromSlash(normalized))
	rel, err := filepath.Rel(cleanBase, targetPath)
	if err != nil {
		return "", false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return targetPath, true
}

func (s *AgentServer) handleExtract(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, http.StatusNotFound, "Route not found", nil)
		return
	}

	upload, err := parseStreamingUpload(r, "zipfile")
	if err != nil {
		jsonError(w, http.StatusBadRequest, fmt.Sprintf("Invalid form data: %v", err), nil)
		return
	}
	defer upload.cleanup()

	dirpath := upload.fields["dirpath"]
	if dirpath == "" {
		jsonError(w, http.StatusBadRequest, "No dirpath has been provided", nil)
		return
	}
	if !upload.hasFile {
		jsonError(w, http.StatusBadRequest, "No zip file has been provided", nil)
		return
	}

	tmpZip, err := os.Open(upload.filePath)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, fmt.Sprintf("Error extracting zip file %v", err), map[string]any{
			"traceback": err.Error(),
		})
		return
	}
	defer tmpZip.Close()

	zipReader, err := zip.NewReader(tmpZip, upload.fileSize)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, fmt.Sprintf("Error extracting zip file %v", err), map[string]any{
			"traceback": err.Error(),
		})
		return
	}

	cleanBase := filepath.Clean(dirpath)
	if err := os.MkdirAll(cleanBase, 0755); err != nil {
		jsonError(w, http.StatusInternalServerError, fmt.Sprintf("Error extracting zip file %v", err), map[string]any{
			"traceback": err.Error(),
		})
		return
	}

	copyBuf := make([]byte, streamCopyChunkSize)
	for _, zf := range zipReader.File {
		targetPath, ok := safeZipTarget(cleanBase, zf.Name)
		if !ok {
			continue
		}
		if targetPath == cleanBase {
			continue
		}
		if err := extractZipFileEntry(zf, targetPath, copyBuf); err != nil {
			jsonError(w, http.StatusInternalServerError, fmt.Sprintf("Error extracting zip file %v", err), map[string]any{
				"traceback": err.Error(),
			})
			return
		}
	}

	jsonSuccess(w, "Successfully extracted zip file", nil)
}

func (s *AgentServer) handleRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, http.StatusNotFound, "Route not found", nil)
		return
	}
	fields, err := parseFormFields(r)
	if err != nil {
		jsonError(w, http.StatusBadRequest, fmt.Sprintf("Invalid form data: %v", err), nil)
		return
	}

	target := fields["path"]
	if target == "" {
		jsonError(w, http.StatusBadRequest, "No path has been provided", nil)
		return
	}

	info, err := os.Lstat(target)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			jsonError(w, http.StatusNotFound, "Path provided does not exist", nil)
			return
		}
		jsonError(w, http.StatusInternalServerError, "Error removing file or directory", map[string]any{
			"traceback": err.Error(),
		})
		return
	}

	if info.IsDir() {
		// Mirror agent.py: mark nested files writable so read-only files (Windows) can be removed.
		_ = filepath.WalkDir(target, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if !d.IsDir() {
				_ = makeWritable(p)
			}
			return nil
		})
		if err := os.RemoveAll(target); err != nil {
			jsonError(w, http.StatusInternalServerError, "Error removing file or directory", map[string]any{
				"traceback": err.Error(),
			})
			return
		}
		// Double-check removal actually succeeded (e.g. unremovable mount/temp root).
		if _, statErr := os.Lstat(target); statErr == nil {
			jsonError(w, http.StatusInternalServerError, "Error removing file or directory", nil)
			return
		}
		jsonSuccess(w, "Successfully deleted directory", nil)
		return
	}

	_ = makeWritable(target)
	if err := os.Remove(target); err != nil {
		jsonError(w, http.StatusInternalServerError, "Error removing file or directory", map[string]any{
			"traceback": err.Error(),
		})
		return
	}
	jsonSuccess(w, "Successfully deleted file", nil)
}
