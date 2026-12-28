// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package probe

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const testSecret = "0123456789abcdef0123456789abcdef"

// serve hands every connection to handle and returns the port.
func serve(t *testing.T, handle func(net.Conn)) int {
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
			go func() {
				defer func() { _ = conn.Close() }()
				handle(conn)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func honest(secret string) func(net.Conn) {
	return func(conn net.Conn) { _ = Prove(conn, secret, "1.6.0", slow) }
}

func checkWith(secret string, port int) Result {
	return TCPProber{Timeout: time.Second, BannerTimeout: slow, Secret: secret}.
		Check(context.Background(), "127.0.0.1", "tcp", port)
}

func TestListenerProvesItself(t *testing.T) {
	res := checkWith(testSecret, serve(t, honest(testSecret)))
	if !res.ListenerConfirmed || res.ListenerVersion != "1.6.0" {
		t.Errorf("résultat = %+v", res)
	}
}

func TestImpostorsAreRefused(t *testing.T) {
	legit := serve(t, honest(testSecret))

	// Une réponse valide, enregistrée lors d'un échange précédent.
	recorded := func() string {
		conn, err := net.Dial("tcp4", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(legit)).String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(slow))
		readLine(conn, bannerMaxBytes)
		_, _ = io.WriteString(conn, strings.Repeat("ab", 16)+"\n")
		return readLine(conn, 65)
	}()
	if len(recorded) != 64 {
		t.Fatalf("réponse enregistrée = %q", recorded)
	}

	greet := func(conn net.Conn) string {
		_ = conn.SetDeadline(time.Now().Add(slow))
		_, _ = io.WriteString(conn, GreetingPrefix+"1.6.0\n")
		return readLine(conn, challengeLen+1)
	}
	attacks := map[string]func(net.Conn){
		"autre secret": honest(strings.Repeat("f", 32)),
		"rejeu": func(conn net.Conn) {
			greet(conn)
			_, _ = io.WriteString(conn, recorded+"\n")
		},
		// L'imposteur transmet le défi à un écouteur légitime et renvoie sa
		// réponse. Elle porte le port de l'écouteur, pas celui de l'imposteur.
		"relais": func(conn net.Conn) {
			challenge := greet(conn)
			other, err := net.Dial("tcp4", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(legit)).String())
			if err != nil {
				return
			}
			defer func() { _ = other.Close() }()
			_ = other.SetDeadline(time.Now().Add(slow))
			readLine(other, bannerMaxBytes)
			_, _ = io.WriteString(other, challenge+"\n")
			_, _ = io.WriteString(conn, readLine(other, 65)+"\n")
		},
		"écho du défi": func(conn net.Conn) {
			challenge := greet(conn)
			_, _ = io.WriteString(conn, challenge+challenge+"\n")
		},
		"réponse vide":      func(conn net.Conn) { greet(conn) },
		"ancienne bannière": func(conn net.Conn) { _, _ = io.WriteString(conn, Banner(testSecret, "1.6.0")) },
		"version falsifiée": func(conn net.Conn) {
			_ = conn.SetDeadline(time.Now().Add(slow))
			_, _ = io.WriteString(conn, GreetingPrefix+"9.9.9\n")
			challenge := readLine(conn, challengeLen+1)
			at := conn.LocalAddr().(*net.TCPAddr).AddrPort()
			_, _ = io.WriteString(conn, answer(testSecret, challenge, at, "1.6.0")+"\n")
		},
	}
	for name, attack := range attacks {
		t.Run(name, func(t *testing.T) {
			res := checkWith(testSecret, serve(t, attack))
			if res.Outcome != OutcomeOpen || res.ListenerConfirmed || res.ListenerVersion != "" {
				t.Errorf("résultat = %+v, l'imposteur ne doit pas être reconnu", res)
			}
		})
	}
}

func TestOldBannerNeedsAnExplicitChoice(t *testing.T) {
	port := serveBanner(t, Banner("jeton", "1.5.0"))
	p := TCPProber{Timeout: time.Second, BannerTimeout: slow, ExpectToken: "jeton"}
	if p.Check(context.Background(), "127.0.0.1", "tcp", port).ListenerConfirmed {
		t.Error("l'ancienne bannière est acceptée sans choix explicite")
	}
	p.TrustBanner = true
	if !p.Check(context.Background(), "127.0.0.1", "tcp", port).ListenerConfirmed {
		t.Error("l'ancienne bannière est refusée malgré le choix explicite")
	}
}

func TestAnswerBindsEveryField(t *testing.T) {
	at := netip.MustParseAddrPort("10.0.0.1:443")
	base := answer(testSecret, "c", at, "v")
	for name, other := range map[string]string{
		"secret":  answer(testSecret+"0", "c", at, "v"),
		"défi":    answer(testSecret, "d", at, "v"),
		"port":    answer(testSecret, "c", netip.MustParseAddrPort("10.0.0.1:444"), "v"),
		"adresse": answer(testSecret, "c", netip.MustParseAddrPort("10.0.0.2:443"), "v"),
		"version": answer(testSecret, "c", at, "w"),
	} {
		if other == base {
			t.Errorf("la réponse ne dépend pas du champ %s", name)
		}
	}
	if answer(testSecret, "c", netip.MustParseAddrPort("[::ffff:10.0.0.1]:443"), "v") != base {
		t.Error("une même adresse IPv4 doit donner la même réponse sous ses deux formes")
	}
}

func TestSecrets(t *testing.T) {
	a, err := NewSecret()
	if err != nil || CheckSecret(a) != nil || len(a) != 64 {
		t.Errorf("secret généré %d caractères, %v", len(a), err)
	}
	if b, _ := NewSecret(); a == b {
		t.Error("deux secrets identiques")
	}
	for _, bad := range []string{"", "motdepasse", strings.Repeat("x", MaxSecretLen+1)} {
		if CheckSecret(bad) == nil {
			t.Errorf("secret de %d caractères accepté", len(bad))
		}
	}
}

// Prove lit des données choisies par n'importe qui sur le réseau.
func FuzzProve(f *testing.F) {
	for _, seed := range []string{"", "\n", strings.Repeat("ab", 16) + "\n", strings.Repeat("AB", 16) + "\r\n", strings.Repeat("z", 4096), "\x00\xff"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, sent string) {
		line := readLine(strings.NewReader(sent), challengeLen+1)
		if len(line) > challengeLen+1 || strings.ContainsAny(line, "\r\n") {
			t.Fatalf("ligne lue = %q", line)
		}
	})
}
