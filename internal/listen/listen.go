// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

// Package listen opens throwaway TCP listeners inside a zone so probes have
// something deterministic to hit. Without it an unanswered port and a
// filtered path look identical from the far side.
package listen

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/terrypsv/Warden/internal/probe"
)

const (
	// writeTimeout bounds the banner write so a stalled peer cannot hold a port.
	writeTimeout = 2 * time.Second
	// acceptPause spaces retries when Accept fails, typically because the
	// process ran out of file descriptors.
	acceptPause = 100 * time.Millisecond
	// MaxPorts caps the listeners of one process, one descriptor each.
	MaxPorts = 1024
)

// NewToken returns a random token identifying one listener deployment.
func NewToken() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("création du jeton : %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// Serve binds every requested port on addr and announces itself to every
// connection with a versioned banner carrying the token, then closes. The
// banner is what lets the prober check a listener was really there instead of
// trusting the operator's -listener flag. It is an identifier, not a
// signature: see docs/THREAT_MODEL.md for what it does not prove. Ports that
// cannot be bound are reported and skipped rather than aborting the whole run.
//
// Each port handles one connection at a time, on the goroutine that accepts:
// a flood queues in the kernel instead of growing the process.
//
// Serve returns when ctx is done. Callers wanting an unattended run should
// bound the context: a listener left behind answers later probes and is then
// indistinguishable from a real service, which silently corrupts a later
// measurement.
func Serve(ctx context.Context, addr string, ports []int, token, version string, logf func(string, ...any)) error {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if len(ports) == 0 {
		return fmt.Errorf("no ports requested")
	}
	if len(ports) > MaxPorts {
		return fmt.Errorf("%d ports demandés, maximum %d par écouteur", len(ports), MaxPorts)
	}
	if err := probe.CheckToken(token); err != nil {
		return err
	}

	// Binding the family explicitly keeps the logs readable: a listener on
	// 0.0.0.0 with the generic network reports connections arriving on [::],
	// which reads like an IPv6 measurement when it is not one.
	network := probe.NetworkFor(addr)
	if network == "tcp" {
		return fmt.Errorf("adresse d'écoute invalide, %q", addr)
	}

	banner := probe.Banner(token, version)
	var (
		wg        sync.WaitGroup
		listeners []net.Listener
	)
	for _, p := range ports {
		target := net.JoinHostPort(addr, strconv.Itoa(p))
		ln, err := net.Listen(network, target)
		if err != nil {
			logf("port %d indisponible, %v", p, err)
			continue
		}
		listeners = append(listeners, ln)
		logf("écoute sur %s", target)
		wg.Go(func() { announce(ctx, ln, banner, logf) })
	}
	if len(listeners) == 0 {
		return fmt.Errorf("aucun port n'a pu être ouvert")
	}

	<-ctx.Done()
	for _, ln := range listeners {
		_ = ln.Close()
	}
	wg.Wait()
	logf("arrêt, ports libérés, %d", len(listeners))
	return nil
}

func announce(ctx context.Context, ln net.Listener, banner string, logf func(string, ...any)) {
	for {
		conn, err := ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			// Giving up here would leave a port that looks closed, and a
			// refusal in strict mode reads as proof of filtering.
			logf("connexion non acceptée sur %s, %v", ln.Addr(), err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(acceptPause):
			}
			continue
		}
		logf("connexion depuis %s vers %s", conn.RemoteAddr(), ln.Addr())
		_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		_, _ = io.WriteString(conn, banner)
		_ = conn.Close()
	}
}
