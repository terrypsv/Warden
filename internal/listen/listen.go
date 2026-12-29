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
	// exchangeTimeout bounds one connection so a stalled peer cannot hold a slot.
	exchangeTimeout = 2 * time.Second
	// perPort caps the connections served at once on one port. A silent peer
	// holds a slot until the timeout, one slot would let it mute the port.
	perPort = 16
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

// Config describes one deployment. Secret makes the listener prove itself to
// a prober holding the same one. Without it, Token goes out in a banner that
// identifies the listener and proves nothing.
type Config struct {
	// Addrs are the addresses to bind, one family each.
	Addrs                  []string
	Ports                  []int
	Secret, Token, Version string
}

// Serve binds every requested port and identifies itself to every connection,
// then closes. That is what lets the prober check a listener was really there
// instead of trusting the operator's -listener flag. Ports that cannot be
// bound are reported and skipped rather than aborting the whole run.
//
// Each port serves a bounded number of connections at once: a flood queues in
// the kernel instead of growing the process.
//
// Serve returns when ctx is done. Callers wanting an unattended run should
// bound the context: a listener left behind answers later probes and is then
// indistinguishable from a real service, which silently corrupts a later
// measurement.
func Serve(ctx context.Context, cfg Config, logf func(string, ...any)) error {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if len(cfg.Ports) == 0 {
		return fmt.Errorf("no ports requested")
	}
	if n := len(cfg.Ports) * len(cfg.Addrs); n > MaxPorts {
		return fmt.Errorf("%d ports à ouvrir, maximum %d par écouteur", n, MaxPorts)
	}
	if cfg.Secret != "" {
		if err := probe.CheckSecret(cfg.Secret); err != nil {
			return err
		}
	} else if err := probe.CheckToken(cfg.Token); err != nil {
		return err
	}

	// Every address is checked before any port is opened.
	if len(cfg.Addrs) == 0 {
		return fmt.Errorf("aucune adresse d'écoute")
	}
	for _, addr := range cfg.Addrs {
		if probe.NetworkFor(addr) == "tcp" {
			return fmt.Errorf("adresse d'écoute invalide, %q", addr)
		}
	}

	var (
		wg        sync.WaitGroup
		listeners []net.Listener
	)
	for _, addr := range cfg.Addrs {
		// Binding the family explicitly keeps the logs readable: a listener on
		// 0.0.0.0 with the generic network reports connections arriving on
		// [::], which reads like an IPv6 measurement when it is not one.
		network := probe.NetworkFor(addr)
		for _, p := range cfg.Ports {
			target := net.JoinHostPort(addr, strconv.Itoa(p))
			ln, err := net.Listen(network, target)
			if err != nil {
				logf("%s indisponible, %v", target, err)
				continue
			}
			listeners = append(listeners, ln)
			logf("écoute sur %s", target)
			wg.Go(func() { accept(ctx, ln, cfg, logf) })
		}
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

func accept(ctx context.Context, ln net.Listener, cfg Config, logf func(string, ...any)) {
	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan struct{}, perPort)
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
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { _ = conn.Close(); <-slots }()
			if cfg.Secret != "" {
				if err := probe.Prove(conn, cfg.Secret, cfg.Version, exchangeTimeout); err != nil {
					logf("aucune preuve demandée par %s", conn.RemoteAddr())
				}
				return
			}
			_ = conn.SetWriteDeadline(time.Now().Add(exchangeTimeout))
			_, _ = io.WriteString(conn, probe.Banner(cfg.Token, cfg.Version))
		})
	}
}
