// Package logviewer provides a zero-dependency embedded web log viewer HTTP handler
// that recursively scans configured log directories and serves a Swagger-style UI.
package logviewer

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
)

//go:embed ui/*
var embeddedUI embed.FS

const (
	defaultMaxFileSize int64 = 500 * 1024 * 1024 // 500 MiB
	defaultMaxFiles          = 1_000_000
)

// Config configures the embedded universal log viewer HTTP handler.
type Config struct {
	// Title shown in the header bar (defaults to "Log Viewer").
	Title string

	// Dirs are one or more root folders scanned recursively for log files (nested folders included).
	Dirs []string

	// Extensions restricts which file extensions are listed.
	// Defaults to: .log, .jsonl, .ndjson, .json, .txt, .out, .err, .csv, .gz
	Extensions []string

	// AllFiles includes every regular file regardless of extension when true.
	AllFiles bool

	// SkipDirs are extra directory names to skip during recursive scanning.
	SkipDirs []string

	// MaxFileSize limits how many bytes may be downloaded per file request (defaults to 500 MiB).
	MaxFileSize int64

	// MaxFiles limits the total number of files returned by api/files (defaults to 1000000).
	MaxFiles int

	// BasicAuthUser and BasicAuthPass optionally protect the entire viewer with HTTP Basic Auth.
	BasicAuthUser string
	BasicAuthPass string
}

// ServeDir is a one-line convenience wrapper for a single folder (including nested subfolders).
func ServeDir(dir string) http.Handler {
	return Handler(Config{Dirs: []string{dir}})
}

// ServeDirs is a convenience wrapper for multiple folders (including nested subfolders).
func ServeDirs(dirs ...string) http.Handler {
	return Handler(Config{Dirs: dirs})
}

// Handler returns an http.Handler serving the embedded Swagger-style log viewer UI
// and its JSON/file streaming APIs. It works with net/http, Gin (gin.WrapH), Echo, Chi, etc.
//
// Example:
//
//	http.Handle("/logs/", http.StripPrefix("/logs", logviewer.Handler(logviewer.Config{
//	    Dirs: []string{"./log"},
//	})))
//
// Note: StripPrefix is optional — the handler automatically detects relative asset/API paths.
func Handler(cfg Config) http.Handler {
	if cfg.Title == "" {
		cfg.Title = "Log Viewer"
	}
	if cfg.MaxFileSize <= 0 {
		cfg.MaxFileSize = defaultMaxFileSize
	}
	uiFS, err := fs.Sub(embeddedUI, "ui")
	if err != nil {
		panic("logviewer: failed to load embedded ui: " + err.Error())
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cfg.BasicAuthUser != "" || cfg.BasicAuthPass != "" {
			u, p, ok := r.BasicAuth()
			uMatch := subtle.ConstantTimeCompare([]byte(u), []byte(cfg.BasicAuthUser)) == 1
			pMatch := subtle.ConstantTimeCompare([]byte(p), []byte(cfg.BasicAuthPass)) == 1
			if !ok || !uMatch || !pMatch {
				w.Header().Set("WWW-Authenticate", `Basic realm="Log Viewer"`)
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}
		}

		setSecurityHeaders(w)

		cleanPath := path.Clean("/" + r.URL.Path)
		// Support mounting without http.StripPrefix (e.g. "/logs/api/files" or "/logs/index.html")
		rel := routeSuffix(cleanPath)

		switch {
		case rel == "api/files":
			handleListFiles(w, r, cfg)
		case rel == "api/file":
			handleReadFile(w, r, cfg)
		case rel == "style.css" || rel == "app.js" || rel == "index.html":
			serveEmbedded(w, uiFS, rel)
		case rel == "":
			serveEmbedded(w, uiFS, "index.html")
		default:
			// Redirect bare mount path without trailing slash to keep relative URLs working.
			if strings.HasSuffix(r.URL.Path, "/") {
				serveEmbedded(w, uiFS, "index.html")
				return
			}
			// Check if it's a known static asset path
			if strings.HasSuffix(cleanPath, "/index.html") {
				serveEmbedded(w, uiFS, "index.html")
				return
			}
			if strings.HasSuffix(cleanPath, "/style.css") {
				serveEmbedded(w, uiFS, "style.css")
				return
			}
			if strings.HasSuffix(cleanPath, "/app.js") {
				serveEmbedded(w, uiFS, "app.js")
				return
			}
			// Otherwise redirect to trailing slash or serve index.html
			if !strings.Contains(path.Base(cleanPath), ".") {
				target := r.URL.Path + "/index.html"
				if r.URL.RawQuery != "" {
					target += "?" + r.URL.RawQuery
				}
				http.Redirect(w, r, target, http.StatusTemporaryRedirect)
				return
			}
			http.NotFound(w, r)
		}
	})
}

func routeSuffix(cleanPath string) string {
	switch {
	case cleanPath == "/" || cleanPath == "":
		return ""
	case strings.HasSuffix(cleanPath, "/api/files"):
		return "api/files"
	case strings.HasSuffix(cleanPath, "/api/file"):
		return "api/file"
	case strings.HasSuffix(cleanPath, "/style.css"):
		return "style.css"
	case strings.HasSuffix(cleanPath, "/app.js"):
		return "app.js"
	case strings.HasSuffix(cleanPath, "/index.html"):
		return "index.html"
	default:
		return strings.TrimPrefix(cleanPath, "/")
	}
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set(
		"Content-Security-Policy",
		"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'self'",
	)
}

func serveEmbedded(w http.ResponseWriter, uiFS fs.FS, name string) {
	data, err := fs.ReadFile(uiFS, name)
	if err != nil {
		http.NotFound(w, nil)
		return
	}
	ext := filepath.Ext(name)
	ctype := mime.TypeByExtension(ext)
	if ctype == "" {
		switch ext {
		case ".html":
			ctype = "text/html; charset=utf-8"
		case ".css":
			ctype = "text/css; charset=utf-8"
		case ".js":
			ctype = "application/javascript; charset=utf-8"
		default:
			ctype = "application/octet-stream"
		}
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(data)
}

func handleListFiles(w http.ResponseWriter, r *http.Request, cfg Config) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	roots, resolved, truncated := scanDirs(cfg)
	files := make([]FileEntry, len(resolved))
	for i, rf := range resolved {
		files[i] = rf.entry
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(FileListResponse{
		Title:     cfg.Title,
		Roots:     roots,
		Files:     files,
		Truncated: truncated,
	})
}

func handleReadFile(w http.ResponseWriter, r *http.Request, cfg Config) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		http.Error(w, "Missing id parameter", http.StatusBadRequest)
		return
	}
	_, resolved, _ := scanDirs(cfg)
	var target *resolvedFile
	for i := range resolved {
		if resolved[i].entry.ID == id {
			target = &resolved[i]
			break
		}
	}
	if target == nil {
		http.Error(w, "File not found", http.StatusNotFound)
		return
	}

	allowed := false
	for _, root := range cfg.Dirs {
		absRoot, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		if isWithinRoot(absRoot, target.absPath) {
			allowed = true
			break
		}
	}
	if !allowed {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	f, err := os.Open(target.absPath)
	if err != nil {
		http.Error(w, "Could not open file", http.StatusInternalServerError)
		return
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		http.Error(w, "Could not stat file", http.StatusInternalServerError)
		return
	}
	if cfg.MaxFileSize > 0 && fi.Size() > cfg.MaxFileSize {
		http.Error(w, "File exceeds MaxFileSize limit", http.StatusRequestEntityTooLarge)
		return
	}

	if target.entry.Gzipped {
		w.Header().Set("Content-Type", "application/gzip")
	} else {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	w.Header().Set("X-Log-Name", target.entry.Name)
	w.Header().Set("X-Log-Path", target.entry.RelPath)
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.Copy(w, io.LimitReader(f, cfg.MaxFileSize))
}

