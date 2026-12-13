// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

//go:build ignore

// fakeconsole answers an agent's enrolment, and nothing else, for
// test-in-container.sh, which builds it with `go build` and runs it inside
// a container with no network, on the loopback address only. It is never
// part of the agent or of a package.
//
// Usage: fakeconsole -listen 127.0.0.1:<port> -token <token> -ready <file>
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
	flag.Parse()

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
			w.Header().Set("content-type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"invalid enrollment token"}`))
			return
		}
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"agent_id":"agent-placeholder","agent_key":"not-a-real-key"}`))
	})
	log.Fatal(http.Serve(ln, mux))
}
