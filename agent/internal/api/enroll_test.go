// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The enrollment token is a credential: a redirect answer must not carry it
// to another host.
func TestEnrollDoesNotFollowRedirect(t *testing.T) {
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	_, _, err := Enroll(srv.URL, "enroll-token", "host", "linux", "test")
	if hit {
		t.Fatal("enrollment request followed the redirect to another host")
	}
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("want an error naming the redirect, got %v", err)
	}
}

func TestEnrollReturnsIdentity(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"agent_id":"a1","agent_key":"k1"}`))
	}))
	defer srv.Close()

	id, key, err := Enroll(srv.URL, "enroll-token", "host", "linux", "test")
	if err != nil || id != "a1" || key != "k1" {
		t.Fatalf("id=%q key=%q err=%v", id, key, err)
	}
}
