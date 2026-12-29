package main

import (
	"fmt"
	"log"
	"net/http"

	logviewer "github.com/shishir1290/golang_log_viewer"
)

func main() {
	mux := http.NewServeMux()

	// Mount just like Swagger: point to one or more folders (nested folders are scanned automatically).
	mux.Handle("/logs/", logviewer.Handler(logviewer.Config{
		Title: "ERP Log Viewer",
		Dirs: []string{
			"./log",
		},
		// Optional HTTP Basic Auth:
		// BasicAuthUser: "admin",
		// BasicAuthPass: "change-me",
	}))

	addr := ":9070"
	fmt.Printf("Log Viewer running at http://localhost%s/logs/index.html#/\n", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}

