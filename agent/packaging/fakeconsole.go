// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

//go:build ignore

// fakeconsole answers an agent's enrolment, and nothing else, for
// test-in-container.sh, which builds it with `go build` and runs it inside
// a container with no network, on the loopback address only. It is never
// part of the agent or of a package.
//
// It logs one line per enrolment request, accepted or refused (never the
// token), so a test can count them: to stderr, and with -log to a file as
// well, which a reader may open while it runs. The Windows job of CI runs
// it on the runner's loopback address too.
//
// Usage: fakeconsole -listen 127.0.0.1:<port> -token <token> -ready <file> [-log <file>]
package main

import (
	"encoding/json"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"os"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8080", "address to listen on")
	token := flag.String("token", "", "the one enrolment token accepted")
	ready := flag.String("ready", "", "file created once the address is listening")
	logFile := flag.String("log", "", "file that also gets the log")
	flag.Parse()
	if *logFile != "" {
		f, err := os.OpenFile(*logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			log.Fatal(err)
		}
		log.SetOutput(io.MultiWriter(os.Stderr, f))
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*ready, nil, 0o600); err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/agent/enroll", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Token string `json:"enrollment_token"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in); err != nil || in.Token != *token {
			log.Print("enrolment refused")
			w.Header().Set("content-type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"invalid enrollment token"}`))
			return
		}
		log.Print("enrolment accepted")
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"agent_id":"agent-placeholder","agent_key":"not-a-real-key"}`))
	})
	log.Fatal(http.Serve(ln, mux))
}
