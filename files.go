package logviewer

import (
	"crypto/sha1"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// FileEntry describes a single discovered log file under a configured root directory.
type FileEntry struct {
	ID      string    `json:"id"`
	Root    string    `json:"root"`
	Dir     string    `json:"dir"`
	Name    string    `json:"name"`
	RelPath string    `json:"relPath"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"modTime"`
	Ext     string    `json:"ext"`
	Gzipped bool      `json:"gzipped,omitempty"`
}

// RootInfo describes a configured root folder passed to the viewer.
type RootInfo struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// FileListResponse is returned by GET api/files.
type FileListResponse struct {
	Title     string      `json:"title"`
	Roots     []RootInfo  `json:"roots"`
	Files     []FileEntry `json:"files"`
	Truncated bool        `json:"truncated,omitempty"`
}

var defaultSkipDirs = map[string]bool{
	".git":         true,
	".hg":          true,
	".svn":         true,
	"node_modules": true,
	"vendor":       true,
	".next":        true,
	"dist":         true,
	"build":        true,
	"__pycache__":  true,
}

var defaultExtensions = []string{
	".log", ".jsonl", ".ndjson", ".json", ".txt", ".out", ".err", ".csv", ".gz",
}

func makeFileID(rootIdx int, relPath string) string {
	sum := sha1.Sum([]byte(filepath.ToSlash(relPath) + "\x00" + string(rune(rootIdx))))
	return hex.EncodeToString(sum[:8])
}

func normalizeExts(exts []string) map[string]bool {
	list := exts
	if len(list) == 0 {
		list = defaultExtensions
	}
	out := make(map[string]bool, len(list))
	for _, e := range list {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		if !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		out[e] = true
	}
	return out
}

func uniqueRootNames(dirs []string) []string {
	absList := make([]string, len(dirs))
	names := make([]string, len(dirs))
	counts := map[string]int{}
	for i, d := range dirs {
		abs, err := filepath.Abs(d)
		if err != nil {
			abs = filepath.Clean(d)
		}
		absList[i] = abs
		base := filepath.Base(abs)
		if base == "." || base == string(filepath.Separator) {
			base = abs
		}
		names[i] = base
		counts[base]++
	}
	for i, n := range names {
		if counts[n] > 1 {
			parent := filepath.Base(filepath.Dir(absList[i]))
			if parent != "." && parent != string(filepath.Separator) {
				names[i] = parent + "/" + n
			} else {
				names[i] = absList[i]
			}
		}
	}
	return names
}

type resolvedFile struct {
	entry   FileEntry
	absPath string
}

// scanDirs walks every configured folder recursively and returns metadata + safe absolute paths.
func scanDirs(cfg Config) ([]RootInfo, []resolvedFile, bool) {
	extSet := normalizeExts(cfg.Extensions)
	skipSet := make(map[string]bool, len(defaultSkipDirs)+len(cfg.SkipDirs))
	for k, v := range defaultSkipDirs {
		skipSet[k] = v
	}
	for _, d := range cfg.SkipDirs {
		skipSet[strings.ToLower(strings.TrimSpace(d))] = true
	}

	maxFiles := cfg.MaxFiles
	if maxFiles <= 0 {
		maxFiles = defaultMaxFiles
	}

	rootNames := uniqueRootNames(cfg.Dirs)
	roots := make([]RootInfo, 0, len(cfg.Dirs))
	var results []resolvedFile
	truncated := false

	for i, rawDir := range cfg.Dirs {
		rootLabel := rootNames[i]
		info := RootInfo{Name: rootLabel}
		absRoot, err := filepath.Abs(rawDir)
		if err != nil {
			roots = append(roots, info)
			continue
		}
		realRoot, err := filepath.EvalSymlinks(absRoot)
		if err != nil {
			realRoot = absRoot
		}
		stat, err := os.Stat(realRoot)
		if err != nil || !stat.IsDir() {
			roots = append(roots, info)
			continue
		}

		_ = filepath.WalkDir(realRoot, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if d.IsDir() {
				if path != realRoot && skipSet[strings.ToLower(d.Name())] {
					return filepath.SkipDir
				}
				return nil
			}
			if len(results) >= maxFiles {
				truncated = true
				return filepath.SkipAll
			}

			name := d.Name()
			ext := strings.ToLower(filepath.Ext(name))
			if !cfg.AllFiles && !extSet[ext] {
				return nil
			}

			fi, err := d.Info()
			if err != nil || !fi.Mode().IsRegular() {
				return nil
			}

			rel, err := filepath.Rel(realRoot, path)
			if err != nil {
				return nil
			}
			relSlash := filepath.ToSlash(rel)
			dirSlash := filepath.ToSlash(filepath.Dir(rel))
			if dirSlash == "." {
				dirSlash = ""
			}

			id := makeFileID(i, relSlash)
			results = append(results, resolvedFile{
				entry: FileEntry{
					ID:      id,
					Root:    rootLabel,
					Dir:     dirSlash,
					Name:    name,
					RelPath: relSlash,
					Size:    fi.Size(),
					ModTime: fi.ModTime(),
					Ext:     ext,
					Gzipped: ext == ".gz",
				},
				absPath: path,
			})
			info.Count++
			return nil
		})
		roots = append(roots, info)
		if truncated {
			break
		}
	}

	sort.Slice(results, func(i, j int) bool {
		return results[i].entry.ModTime.After(results[j].entry.ModTime)
	})
	return roots, results, truncated
}

// isWithinRoot verifies path stays strictly inside root (prevents path traversal / symlink escapes).
func isWithinRoot(root, path string) bool {
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return false
	}
	realPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(realRoot, realPath)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

