// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package listen

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/terrypsv/Warden/internal/probe"
)

const secret = "0123456789abcdef0123456789abcdef"

func start(t *testing.T, cfg Config) int {
	t.Helper()
	free, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := free.Addr().(*net.TCPAddr).Port
	_ = free.Close()

	cfg.Addrs, cfg.Ports, cfg.Version = []string{"127.0.0.1"}, []int{port}, "test"
	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan struct{}, 1), make(chan error, 1)
	go func() {
		done <- Serve(ctx, cfg, func(format string, _ ...any) {
			if strings.HasPrefix(format, "écoute sur") {
				ready <- struct{}{}
			}
		})
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("Serve: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return port
}

// Des clients muets ne doivent pas rendre l'écouteur muet à son tour: il
// passerait pour absent, et la zone perdrait son mode strict.
func TestSilentPeersDoNotMuteThePort(t *testing.T) {
	port := start(t, Config{Secret: secret})
	for range perPort - 1 {
		conn, err := net.Dial("tcp4", (&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}).String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
	}
	begin := time.Now()
	res := probe.TCPProber{Timeout: 10 * time.Second, BannerTimeout: 30 * time.Second, Secret: secret}.
		Check(context.Background(), "127.0.0.1", "tcp", port)
	if !res.ListenerConfirmed {
		t.Errorf("écouteur non prouvé après %s: %+v", time.Since(begin), res)
	}
}

// Un seul écouteur couvre les deux familles d'une zone.
func TestServeBindsBothFamilies(t *testing.T) {
	free, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 indisponible sur cette machine: %v", err)
	}
	port := free.Addr().(*net.TCPAddr).Port
	_ = free.Close()

	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan string, 4), make(chan error, 1)
	go func() {
		done <- Serve(ctx, Config{Addrs: []string{"127.0.0.1", "::1"}, Ports: []int{port}, Secret: secret, Version: "test"},
			func(format string, _ ...any) {
				select {
				case ready <- format:
				default:
				}
			})
	}()
	for range 2 {
		if line := <-ready; !strings.HasPrefix(line, "écoute sur") {
			t.Fatalf("journal = %q", line)
		}
	}
	for _, host := range []string{"127.0.0.1", "::1"} {
		res := probe.TCPProber{Timeout: 10 * time.Second, BannerTimeout: 30 * time.Second, Secret: secret}.
			Check(context.Background(), host, "tcp", port)
		if !res.ListenerConfirmed {
			t.Errorf("%s: %+v", host, res)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

func TestServeRefusesAWeakIdentity(t *testing.T) {
	for name, cfg := range map[string]Config{
		"secret court": {Addrs: []string{"127.0.0.1"}, Ports: []int{1}, Secret: "court"},
		"rien":         {Addrs: []string{"127.0.0.1"}, Ports: []int{1}},
		"nom d'hôte":   {Addrs: []string{"127.0.0.1", "exemple.lan"}, Ports: []int{1}, Secret: secret},
	} {
		if Serve(t.Context(), cfg, nil) == nil {
			t.Errorf("%s: accepté", name)
		}
	}
}
