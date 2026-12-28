// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package probe

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

// The exchange that proves a listener, one line each way:
//
//	listener   WARDEN/2 <version>
//	prober     <challenge, 16 random bytes in hex>
//	listener   <HMAC-SHA256 of the challenge, address, port and version, in hex>
//
// The secret never travels. A fresh challenge makes a recorded answer
// useless, and the address inside the answer stops another legitimate
// listener from being used to answer for a machine it is not on.

// GreetingPrefix announces a listener able to prove itself.
const GreetingPrefix = "WARDEN/2 "

const (
	// MinSecretLen is 128 bits in hex. Anyone reaching a listener can ask for
	// an answer and then guess the secret offline, so a word is not enough.
	MinSecretLen = 32
	// MaxSecretLen only bounds what is read from a file.
	MaxSecretLen = 256

	challengeLen = 2 * 16
)

// NewSecret returns 256 random bits in hex.
func NewSecret() (string, error) { return randomHex(32) }

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("tirage aléatoire : %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// CheckSecret refuses a secret too short to resist an offline search.
func CheckSecret(secret string) error {
	if len(secret) < MinSecretLen || len(secret) > MaxSecretLen {
		return fmt.Errorf("secret de %d caractères, %d à %d attendus. En créer un avec warden secret", len(secret), MinSecretLen, MaxSecretLen)
	}
	return nil
}

// answer is what the listener bound to at must reply to a challenge.
func answer(secret, challenge string, at netip.AddrPort, version string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	// Every field but the last has a fixed form without a line feed, so two
	// different sets of fields never give the same message.
	fmt.Fprintf(mac, "WARDEN/2 listener\n%s\n%s\n%s", challenge, canonical(at), version)
	return hex.EncodeToString(mac.Sum(nil))
}

// canonical writes an endpoint the same way on both sides, whatever the form
// the system reports it in.
func canonical(at netip.AddrPort) string {
	return netip.AddrPortFrom(at.Addr().Unmap().WithZone(""), at.Port()).String()
}

// Prove runs the listener side on one connection, within timeout.
func Prove(conn net.Conn, secret, version string, timeout time.Duration) error {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	if _, err := io.WriteString(conn, GreetingPrefix+version+"\n"); err != nil {
		return err
	}
	challenge := readLine(conn, challengeLen+1)
	if raw, err := hex.DecodeString(challenge); err != nil || len(raw) != challengeLen/2 {
		return fmt.Errorf("aucun défi valide reçu")
	}
	local, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return fmt.Errorf("adresse locale illisible")
	}
	_, err := io.WriteString(conn, answer(secret, challenge, local.AddrPort(), version)+"\n")
	return err
}

// challengeListener runs the prober side once the greeting was read. It
// returns the version of the listener, which is part of what is proven.
func challengeListener(conn net.Conn, greeting, secret string) (version string, proven bool) {
	version, ok := strings.CutPrefix(greeting, GreetingPrefix)
	if !ok || version == "" {
		return "", false
	}
	remote, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return "", false
	}
	challenge, err := randomHex(challengeLen / 2)
	if err != nil {
		return "", false
	}
	if _, err := io.WriteString(conn, challenge+"\n"); err != nil {
		return "", false
	}
	want := answer(secret, challenge, remote.AddrPort(), version)
	got := readLine(conn, len(want)+1)
	if !hmac.Equal([]byte(got), []byte(want)) {
		return "", false
	}
	return version, true
}

// readLine reads up to limit bytes and returns the first line. One Read may
// return half of it: TCP does not preserve write boundaries. The deadline is
// the caller's.
func readLine(r io.Reader, limit int) string {
	buf := make([]byte, 0, limit)
	for len(buf) < limit && !strings.ContainsAny(string(buf), "\r\n") {
		n, err := r.Read(buf[len(buf):limit])
		buf = buf[:len(buf)+n]
		if err != nil {
			break
		}
	}
	line := string(buf)
	if i := strings.IndexAny(line, "\r\n"); i >= 0 {
		line = line[:i]
	}
	return line
}
