package logviewer

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHandlerNestedFoldersAndStreaming(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "request_body_log", "2026-12")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "node_modules"), 0o755); err != nil {
		t.Fatal(err)
	}

	logContent := `{"timestamp":"2026-12-21T13:14:04+06:00","method":"POST","path":"/api/v1/auth/login","status_code":200}` + "\n"
	logFile := filepath.Join(nested, "app.log")
	if err := os.WriteFile(logFile, []byte(logContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "node_modules", "ignored.log"), []byte("ignore me"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "notes.bin"), []byte("binary"), 0o644); err != nil {
		t.Fatal(err)
	}

	h := Handler(Config{
		Title: "Test ERP Logs",
		Dirs:  []string{root},
	})

	// 1. Bare mount path serves index.html
	req := httptest.NewRequest(http.MethodGet, "/logs/index.html", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for index.html, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Log Viewer") {
		t.Fatalf("expected index.html body to contain Log Viewer")
	}

	// 2. Static assets
	for _, asset := range []string{"/logs/style.css", "/logs/app.js"} {
		r := httptest.NewRequest(http.MethodGet, asset, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK || w.Body.Len() == 0 {
			t.Fatalf("expected 200 non-empty for %s, got %d (%d bytes)", asset, w.Code, w.Body.Len())
		}
	}

	// 3. List files finds nested log and skips node_modules & non-log ext
	req = httptest.NewRequest(http.MethodGet, "/logs/api/files", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for api/files, got %d", rec.Code)
	}
	var resp FileListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Title != "Test ERP Logs" {
		t.Fatalf("unexpected title: %q", resp.Title)
	}
	if len(resp.Files) != 1 {
		t.Fatalf("expected 1 file, got %d: %+v", len(resp.Files), resp.Files)
	}
	if resp.Files[0].RelPath != "request_body_log/2026-12/app.log" {
		t.Fatalf("unexpected relPath: %q", resp.Files[0].RelPath)
	}

	// 4. Stream file by ID
	req = httptest.NewRequest(http.MethodGet, "/logs/api/file?id="+resp.Files[0].ID, nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for api/file, got %d", rec.Code)
	}
	if rec.Body.String() != logContent {
		t.Fatalf("unexpected file body: %q", rec.Body.String())
	}

	// 5. Unknown ID returns 404
	req = httptest.NewRequest(http.MethodGet, "/logs/api/file?id=doesnotexist", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown id, got %d", rec.Code)
	}
}

func TestHandlerBasicAuth(t *testing.T) {
	root := t.TempDir()
	h := Handler(Config{
		Dirs:          []string{root},
		BasicAuthUser: "admin",
		BasicAuthPass: "secret",
	})

	req := httptest.NewRequest(http.MethodGet, "/logs/api/files", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/logs/api/files", nil)
	req.SetBasicAuth("admin", "secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid auth, got %d", rec.Code)
	}
}

