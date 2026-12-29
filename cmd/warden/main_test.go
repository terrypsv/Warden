// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/terrypsv/Warden/internal/finding"
	"github.com/terrypsv/Warden/internal/listen"
	"github.com/terrypsv/Warden/internal/probe"
)

type result struct {
	code        int
	out, errOut string
}

func warden(ctx context.Context, args ...string) result {
	var out, errOut bytes.Buffer
	code := run(ctx, args, &out, &errOut)
	return result{code, out.String(), errOut.String()}
}

// matrixFile declares one flow towards loopback. Only the target zone is ever
// dialled, so the source address does not need to exist on the machine.
func matrixFile(t *testing.T, action string, port int) string {
	t.Helper()
	body := fmt.Sprintf(`version: 1
default: deny
sweep_ports: [%[2]d]
zones:
  - {name: source, cidr: 127.0.1.0/24, probe: 127.0.1.1}
  - {name: cible, cidr: 127.0.0.0/24, probe: 127.0.0.1}
flows:
  - {from: source, to: cible, proto: tcp, ports: [%[2]d], action: %[1]s}
`, action, port)
	path := filepath.Join(t.TempDir(), "matrice été.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().(*net.TCPAddr).Port
}

// service answers with text, then closes.
func service(t *testing.T, text string) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(conn, text)
			_ = conn.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func itoa(n int) string { return strconv.Itoa(n) }

// listener runs the real warden listener and returns once it is bound.
func listener(t *testing.T, secretPath string) int {
	t.Helper()
	secret, err := readSecret(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan struct{}, 1), make(chan error, 1)
	go func() {
		done <- listen.Serve(ctx, listen.Config{Addrs: []string{"127.0.0.1"}, Ports: []int{port}, Secret: secret, Version: version}, func(format string, _ ...any) {
			if strings.HasPrefix(format, "écoute sur") {
				ready <- struct{}{}
			}
		})
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("écouteur non démarré: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return port
}

func verifyArgs(matrix, report string, extra ...string) []string {
	return append([]string{"verify", "-matrix", matrix, "-from", "source",
		"-no-locality-check", "-timeout", "1s", "-out", report}, extra...)
}

func readReport(t *testing.T, path string) finding.Report {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var r finding.Report
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestStrictModeEndToEnd(t *testing.T) {
	key := secretFile(t)
	matrix := matrixFile(t, "allow", listener(t, key))
	report := filepath.Join(t.TempDir(), "rapport.json")

	ready := warden(t.Context(), "preflight", "-matrix", matrix, "-from", "source", "-no-locality-check", "-timeout", "30s", "-secret-file", key)
	if ready.code != exitOK || !strings.Contains(ready.out, "écouteur prouvé") {
		t.Fatalf("preflight: %+v", ready)
	}
	got := warden(t.Context(), verifyArgs(matrix, report, "-listener", "-secret-file", key, "-timeout", "30s")...)
	if got.code != exitOK {
		t.Fatalf("verify: %+v", got)
	}
	run := readReport(t, report).Run.Context
	if run["listener_proof"] != "challenge" || run["strict_zones"] != "cible" || run["locality_check"] != "disabled" {
		t.Errorf("contexte = %v", run)
	}
}

// Un écouteur lent reste un écouteur: l'attente suit -timeout.
func TestSlowListenerIsStillConfirmed(t *testing.T) {
	key := secretFile(t)
	secret, err := readSecret(key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			time.Sleep(probe.DefaultBannerTimeout + 300*time.Millisecond)
			_ = probe.Prove(conn, secret, version, 30*time.Second)
			_ = conn.Close()
		}
	}()
	matrix := matrixFile(t, "allow", ln.Addr().(*net.TCPAddr).Port)
	args := []string{"-matrix", matrix, "-from", "source", "-no-locality-check", "-timeout", "30s", "-secret-file", key}
	if got := warden(t.Context(), append([]string{"preflight"}, args...)...); got.code != exitOK {
		t.Errorf("preflight: %+v", got)
	}
	got := warden(t.Context(), append([]string{"verify", "-listener", "-brief"}, args...)...)
	if got.code != exitOK || !strings.Contains(got.out, "strict=cible") {
		t.Errorf("verify: %+v", got)
	}
}

func TestLeakExitsNonCompliant(t *testing.T) {
	matrix := matrixFile(t, "deny", service(t, ""))
	report := filepath.Join(t.TempDir(), "rapport.json")

	if got := warden(t.Context(), verifyArgs(matrix, report)...); got.code != exitNonCompliant {
		t.Fatalf("verify: %+v", got)
	}
	if f := readReport(t, report).Findings[0]; f.Status != finding.StatusFail || f.Expected != "deny" {
		t.Errorf("constat = %+v", f)
	}
}

func TestWithoutListenerRefusalStaysReview(t *testing.T) {
	matrix := matrixFile(t, "deny", freePort(t))
	report := filepath.Join(t.TempDir(), "rapport.json")

	got := warden(t.Context(), verifyArgs(matrix, report, "-listener", "-secret-file", secretFile(t))...)
	if got.code != exitOK {
		t.Fatalf("verify: %+v", got)
	}
	r := readReport(t, report)
	if observed := r.Findings[len(r.Findings)-1].Observed; strings.HasPrefix(observed, "filtered") {
		t.Skipf("cette machine filtre un port fermé en bouclage: %s", observed)
	}
	for _, f := range r.Findings {
		if f.Status != finding.StatusReview {
			t.Errorf("%s: status = %q, attendu review", f.Title, f.Status)
		}
	}
}

func TestUsageErrorsExitOne(t *testing.T) {
	matrix := matrixFile(t, "deny", 9)
	cases := [][]string{
		{},
		{"inconnue"},
		{"plan", "-matrix", matrix},
		{"preflight", "-matrix", matrix},
		{"verify", "-matrix", matrix},
		{"discover", "-matrix", matrix},
		{"discover", "-matrix", matrix, "-from", "source", "-ports", "1-99999"},
		{"verify", "-matrix", matrix, "-from", "source", "-parallel", "0"},
		{"verify", "-matrix", matrix, "-from", "source", "-timeout", "0s"},
		{"verify", "-matrix", matrix, "-from", "source", "-token", "deux mots"},
		{"verify", "-matrix", matrix, "-from", "source", "oubli", "-listener"},
		{"listen", "-ports", "0"},
		{"validate", "-matrix", matrix, "-color", "arc-en-ciel"},
		{"listen", "-ports", "9", "-token", "deux mots"},
		{"listen", "-ports", "9", "-token", "a", "-secret-file", "b"},
		{"preflight", "-matrix", matrix, "-from", "source"},
		{"verify", "-matrix", matrix, "-from", "source", "-listener"},
		{"verify", "-matrix", matrix, "-from", "source", "-listener", "-token", "a"},
		{"secret"},
		{"listen", "-ports", "9", "-duration", "-1s"},
	}
	for _, name := range []string{"validate", "plan", "preflight", "verify", "discover", "listen", "secret"} {
		cases = append(cases, []string{name, "-inconnu"})
	}
	for _, args := range cases {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			got := warden(t.Context(), args...)
			if got.code != exitUsage || got.errOut == "" || got.out != "" {
				t.Errorf("%+v, attendu code 1 et un message sur la sortie d'erreur", got)
			}
		})
	}
}

func TestRuntimeErrorsExitTwo(t *testing.T) {
	absent := filepath.Join(t.TempDir(), "absente.yaml")
	for _, name := range []string{"validate", "plan", "preflight", "verify", "discover"} {
		args := []string{name, "-matrix", absent}
		if name != "validate" {
			args = append(args, "-from", "source")
		}
		if name == "preflight" {
			args = append(args, "-trust-banner")
		}
		if got := warden(t.Context(), args...); got.code != exitRuntime {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestHelpAndVersion(t *testing.T) {
	for _, args := range [][]string{{"help"}, {"--help"}, {"verify", "-h"}, {"--version"}} {
		if got := warden(t.Context(), args...); got.code != exitOK || got.out == "" || got.errOut != "" {
			t.Errorf("%v: %+v", args, got)
		}
	}
}

// Une mesure interrompue ne doit rendre ni verdict ni rapport: les sondes
// annulées passaient auparavant pour autant de flux bloqués.
func TestInterruptedRunGivesNoVerdict(t *testing.T) {
	matrix := matrixFile(t, "deny", service(t, ""))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	for _, name := range []string{"verify", "discover"} {
		report := filepath.Join(t.TempDir(), "rapport.json")
		args := verifyArgs(matrix, report)
		args[0] = name
		if got := warden(ctx, args...); got.code != exitInterrupted || got.out != "" {
			t.Errorf("%s: %+v", name, got)
		}
		if _, err := os.Stat(report); !os.IsNotExist(err) {
			t.Errorf("%s: un rapport a été écrit", name)
		}
	}
}

func TestDiscoverNeutralisesBannerAndAlwaysReports(t *testing.T) {
	hostile := service(t, "220 ok\x1b]52;c;cm0=\x07\x1b[2J\u202e\r\n")
	quiet := freePort(t)
	matrix := matrixFile(t, "deny", quiet)
	report := filepath.Join(t.TempDir(), "rapport.json")
	args := []string{"discover", "-matrix", matrix, "-from", "source", "-no-locality-check", "-timeout", "1s", "-out", report, "-ports"}

	got := warden(t.Context(), append(args, fmt.Sprint(hostile))...)
	if got.code != exitNonCompliant || !strings.Contains(got.out, `\x1b`) {
		t.Errorf("discover: %+v", got)
	}
	raw, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{got.out, string(raw)} {
		if strings.ContainsAny(text, "\x1b\x07\u202e") {
			t.Errorf("caractère de contrôle non neutralisé: %q", text)
		}
	}

	// Rien ne répond: le rapport précédent doit quand même être remplacé.
	if got := warden(t.Context(), append(args, fmt.Sprint(quiet))...); got.code != exitOK {
		t.Fatalf("discover: %+v", got)
	}
	if n := len(readReport(t, report).Findings); n != 0 {
		t.Errorf("%d constat(s) de la mesure précédente encore présents", n)
	}
}

func TestListenStopsAfterDuration(t *testing.T) {
	start := time.Now()
	got := warden(t.Context(), "listen", "-addr", "127.0.0.1", "-ports", fmt.Sprint(freePort(t)), "-duration", "200ms")
	if got.code != exitOK || time.Since(start) > 5*time.Second {
		t.Errorf("listen: %+v en %s", got, time.Since(start))
	}
}

func FuzzParsePorts(f *testing.F) {
	for _, seed := range []string{"", "22,80", "22,22", "0", "65536", ",,", "-1", "99999999999999999999"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		ports, err := parsePorts(raw)
		if err != nil {
			return
		}
		if len(ports) == 0 || len(ports) > listen.MaxPorts {
			t.Fatalf("%d ports acceptés", len(ports))
		}
		for i, p := range ports {
			if p < 1 || p > 65535 || i > 0 && p <= ports[i-1] {
				t.Fatalf("liste non triée, en double ou hors bornes: %v", ports)
			}
		}
	})
}
