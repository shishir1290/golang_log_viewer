# golang_log_viewer

A zero-dependency Go package that embeds a Swagger-style universal web log viewer directly inside your Go binary using `//go:embed`.

Just pass one or more folder paths in `main.go` — it **automatically scans nested subfolders**, groups them in a collapsible sidebar tree, and opens any log format in the browser:

- HTTP JSONL / JSON arrays (with **multipart/form-data** file/field viewer & JWT/secret masking)
- Generic structured JSON / JSONL (Pino, Winston, Bunyan, Zap, slog, etc.)
- Nginx / Apache Common & Combined access logs
- `logfmt` / key=value logs
- RFC 3164 BSD syslog & timestamped logs
- Plain text with automatic **multiline stack-trace grouping**
- `.gz` compressed logs (decompressed in the browser)

## Installation

```bash
go get github.com/shishir1290/golang_log_viewer@latest
```

## Quick Start (`net/http`)

```go
package main

import (
    "net/http"
    logviewer "github.com/shishir1290/golang_log_viewer"
)

func main() {
    http.Handle("/logs/", logviewer.Handler(logviewer.Config{
        Title: "ERP Log Viewer",
        Dirs:  []string{"./log"}, // nested folders scanned automatically
    }))

    // Open: http://localhost:9070/logs/index.html#/
    http.ListenAndServe(":9070", nil)
}
```

Or the one-liner for a single folder:

```go
http.Handle("/logs/", logviewer.ServeDir("./log"))
```

### Multiple folders

```go
http.Handle("/logs/", logviewer.ServeDirs(
    "./log/request_body_log",
    "./log/error_log",
    "/var/log/nginx",
))
```

## Gin / Echo / Chi

```go
// Gin
r.GET("/logs/*any", gin.WrapH(logviewer.Handler(logviewer.Config{
    Dirs: []string{"./log"},
})))

// Chi
r.Mount("/logs", logviewer.Handler(logviewer.Config{
    Dirs: []string{"./log"},
}))

// Echo
e.GET("/logs/*", echo.WrapHandler(logviewer.Handler(logviewer.Config{
    Dirs: []string{"./log"},
})))
```

## Options (`logviewer.Config`)

| Field | Default | Description |
|-------|---------|-------------|
| `Title` | `"Log Viewer"` | Title shown in the header bar |
| `Dirs` | — | Root folders scanned recursively (nested subfolders included) |
| `Extensions` | `.log .jsonl .ndjson .json .txt .out .err .csv .gz` | Allowed file extensions |
| `AllFiles` | `false` | Show every regular file regardless of extension |
| `SkipDirs` | — | Extra folder names to skip (skips `.git`, `node_modules`, `vendor`, etc. by default) |
| `MaxFileSize` | `500 MiB` | Max bytes served per file |
| `MaxFiles` | `1000000` | Max files returned in the tree |
| `BasicAuthUser` / `BasicAuthPass` | `""` | Optional HTTP Basic Auth |

## Run the example

```bash
cd golang_log_viewer
go run ./example
# Open http://localhost:9070/logs/index.html#/
```

## License

MIT License — see [LICENSE](./LICENSE).

