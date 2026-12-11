// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"errors"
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

// A console that refuses enrollment (the hostname is already enrolled and
// re-enrollment is not open) says why; the operator must see that text.
func TestEnrollRefusedCarriesTheConsolesMessage(t *testing.T) {
	const msg = "host-a is already enrolled; allow re-enrollment in the console first"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"hostname_enrolled","message":"` + msg + `"}`))
	}))
	defer srv.Close()

	_, _, err := Enroll(srv.URL, "enroll-token", "host-a", "linux", "test")
	var refused *EnrollRefusedError
	if !errors.As(err, &refused) {
		t.Fatalf("want an EnrollRefusedError, got %v", err)
	}
	if refused.Message != msg {
		t.Fatalf("Message = %q, want %q", refused.Message, msg)
	}
}

// Any other failure is not a refusal.
func TestEnrollFailureIsNotARefusal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message":"invalid enrollment token"}`))
	}))
	defer srv.Close()

	_, _, err := Enroll(srv.URL, "enroll-token", "host-a", "linux", "test")
	var refused *EnrollRefusedError
	if err == nil || errors.As(err, &refused) {
		t.Fatalf("want a plain error, got %v", err)
	}
}

// The enrollment answer is read through a 1 MiB limit.
func TestEnrollReadsAtMost1MiB(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"pad":"` + strings.Repeat("x", 2<<20) + `","agent_id":"a1","agent_key":"k1"}`))
	}))
	defer srv.Close()
	if _, _, err := Enroll(srv.URL, "enroll-token", "host", "linux", "test"); err == nil {
		t.Fatal("took an answer over 1 MiB")
	}
}
