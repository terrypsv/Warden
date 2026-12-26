// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package discover

import (
	"context"
	"testing"

	"github.com/terrypsv/Warden/internal/matrix"
	"github.com/terrypsv/Warden/internal/probe"
)

type brokenProber struct{}

func (brokenProber) Check(context.Context, string, string, int) probe.Result {
	return probe.Result{Outcome: probe.OutcomeError, Detail: "too many open files"}
}

func TestRunRefusesAnOversizedSweep(t *testing.T) {
	ports, err := ParsePortSpec("1-65535")
	if err != nil || len(ports) != 65535 {
		t.Fatalf("%d ports, %v", len(ports), err)
	}
	r := newRunner(t, fakeProber{}, ports)
	if _, err := r.Run(context.Background()); err != nil {
		t.Errorf("une plage complète vers une zone doit passer: %v", err)
	}
	r.Matrix.Zones = append(r.Matrix.Zones, matrix.Zone{Name: "lan", CIDR: "10.10.10.0/24", Probe: "10.10.10.1"})
	if _, err := r.Run(context.Background()); err == nil {
		t.Error("une plage complète vers deux zones doit être refusée")
	}
}

func TestRunDoesNotHideBrokenProbes(t *testing.T) {
	if _, err := newRunner(t, brokenProber{}, []int{80, 81}).Run(context.Background()); err == nil {
		t.Error("aucune sonde n'a abouti, ce n'est pas un réseau sans service")
	}
}

func FuzzParsePortSpec(f *testing.F) {
	for _, seed := range []string{"", "22,80", "8000-8100", "8100-8000", "1-65535", "0-1", "65535-65536", "-", "1-2-3", "22,22-22", "1-99999999999999999999"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, spec string) {
		ports, err := ParsePortSpec(spec)
		if err != nil {
			return
		}
		for i, p := range ports {
			if p < 1 || p > 65535 || i > 0 && p <= ports[i-1] {
				t.Fatalf("liste non triée, en double ou hors bornes pour %q", spec)
			}
		}
	})
}
