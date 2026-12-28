// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package probe

import (
	"context"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"
)

func TestVisible(t *testing.T) {
	cases := map[string]string{
		"SSH-2.0-OpenSSH_9.6": "SSH-2.0-OpenSSH_9.6",
		"prêt, 日本":            "prêt, 日本",
		"\x1b[31mrouge":       `\x1b[31mrouge`,
		"a\tb\u009b":          `a\x09b\x9b`,
		"\u202egnp\u200b":     "U+202EgnpU+200B",
		"\xff\xfe":            `\xff\xfe`,
	}
	for in, want := range cases {
		if got := Visible(in); got != want {
			t.Errorf("Visible(%q) = %q, attendu %q", in, got, want)
		}
	}
}

func TestCheckToken(t *testing.T) {
	for _, ok := range []string{"a", "deadbeefcafe0001", strings.Repeat("x", MaxTokenLen)} {
		if err := CheckToken(ok); err != nil {
			t.Errorf("%q refusé: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "deux mots", "a\n", "é", strings.Repeat("x", MaxTokenLen+1)} {
		if CheckToken(bad) == nil {
			t.Errorf("%q accepté", bad)
		}
	}
}

// Une bannière coupée en deux segments reste une seule bannière.
func TestCheckReadsASplitBanner(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		banner := Banner("jeton", "1.3.0")
		_, _ = io.WriteString(conn, banner[:11])
		time.Sleep(50 * time.Millisecond)
		_, _ = io.WriteString(conn, banner[11:])
		_ = conn.Close()
	}()

	res := TCPProber{Timeout: time.Second, BannerTimeout: slow, TrustBanner: true, ExpectToken: "jeton"}.
		Check(context.Background(), "127.0.0.1", "tcp", ln.Addr().(*net.TCPAddr).Port)
	if !res.ListenerConfirmed || res.ListenerVersion != "1.3.0" {
		t.Errorf("résultat = %+v", res)
	}
}

// Le texte de l'erreur suit la langue du système, le code non.
func TestClassifyReadsTheSystemCode(t *testing.T) {
	refused := syscall.ECONNREFUSED
	if _, known := classifyErrno(refused); !known {
		refused = 10061 // WSAECONNREFUSED
	}
	err := &net.OpError{Op: "dial", Err: localised{refused}}
	if got := Classify(err); got != OutcomeRefused {
		t.Errorf("Classify = %q, attendu refused", got)
	}
}

type localised struct{ code syscall.Errno }

func (localised) Error() string   { return "l'ordinateur cible l'a expressément refusée" }
func (l localised) Unwrap() error { return l.code }

// Le bouclage a toujours une route. L'absence de route dépend de la machine:
// le test la cherche sur une adresse IPv6 globale, et saute s'il y en a une.
func TestMissingRouteIsAnError(t *testing.T) {
	if !hasRoute("127.0.0.1") {
		t.Error("le bouclage a une route")
	}
	const host = "2001:db8::1" // réservée à la documentation
	if hasRoute(host) {
		t.Skip("cette machine a une route IPv6 globale")
	}
	if res := (TCPProber{Timeout: time.Second}).Check(context.Background(), host, "tcp", 443); res.Outcome != OutcomeError {
		t.Errorf("résultat = %+v, attendu error", res)
	}
}

func FuzzBanner(f *testing.F) {
	for _, seed := range []string{
		"", "WARDEN/1 ", "WARDEN/1 abc", "WARDEN/1 abc 1.3.0", "WARDEN/1  abc\t1", "WARDEN/0 abc",
		"SSH-2.0-OpenSSH_9.6", "\x1b]52;c;cm0=\x07", "\u202e", "\xff\x00", strings.Repeat("A", 4096),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		shown := Visible(raw)
		if !utf8.ValidString(shown) || strings.ContainsFunc(shown, func(r rune) bool { return !unicode.IsPrint(r) }) {
			t.Fatalf("Visible(%q) = %q", raw, shown)
		}
		token, version, ok := ParseBanner(raw)
		if ok != (token != "") || !ok && version != "" {
			t.Fatalf("ParseBanner(%q) = %q %q %v", raw, token, version, ok)
		}
		if MatchBanner(raw, "attendu") && token != "attendu" {
			t.Fatalf("jeton %q accepté", token)
		}
	})
}
