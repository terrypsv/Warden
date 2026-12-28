// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func secretFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "campagne été.key")
	if got := warden(t.Context(), "secret", "-out", path); got.code != exitOK || !strings.Contains(got.out, path) {
		t.Fatalf("secret: %+v", got)
	}
	return path
}

func TestSecretFileIsPrivateAndNeverOverwritten(t *testing.T) {
	path := secretFile(t)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := warden(t.Context(), "secret", "-out", path)
	after, _ := os.ReadFile(path)
	if got.code != exitRuntime || string(after) != string(before) {
		t.Errorf("un secret existant a été remplacé: %+v", got)
	}
	if strings.Contains(got.out+got.errOut, strings.TrimSpace(string(before))) {
		t.Error("le secret apparaît à l'écran")
	}

	if runtime.GOOS == "windows" {
		t.Skip("Windows n'a pas de droits POSIX, le contrôle tourne sous Linux et macOS")
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("droits = %v, %v", info.Mode(), err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecret(path); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Errorf("secret lisible par tous accepté: %v", err)
	}
}

func TestSecretComesFromTheEnvironment(t *testing.T) {
	path := secretFile(t)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(secretEnv, string(raw))
	matrix := matrixFile(t, "allow", listener(t, path))
	got := warden(t.Context(), "preflight", "-matrix", matrix, "-from", "source", "-no-locality-check", "-timeout", "30s")
	if got.code != exitOK {
		t.Errorf("preflight: %+v", got)
	}
}

// Sans secret, un service qui imite la bannière ne doit pas se cacher de
// discover.
func TestDiscoverIsNotFooledByACopiedBanner(t *testing.T) {
	matrix := matrixFile(t, "deny", 9)
	port := service(t, "WARDEN/1 copie 1.0.0\n")
	for _, extra := range [][]string{nil, {"-secret-file", secretFile(t)}} {
		args := append([]string{"discover", "-matrix", matrix, "-from", "source", "-no-locality-check", "-ports", itoa(port)}, extra...)
		if got := warden(t.Context(), args...); got.code != exitNonCompliant || !strings.Contains(got.out, "hors registre") {
			t.Errorf("%v: %+v", extra, got)
		}
	}
}
