// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package discover

import (
	"context"
	"strings"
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

func TestDiscoverSweepsBothFamilies(t *testing.T) {
	r := newRunner(t, fakeProber{open: map[int]probe.Result{
		80: {Outcome: probe.OutcomeOpen}, 8081: {Outcome: probe.OutcomeOpen},
	}}, []int{80, 8081})
	for i := range r.Matrix.Zones {
		if r.Matrix.Zones[i].Name == "dmz" {
			r.Matrix.Zones[i].CIDR6, r.Matrix.Zones[i].Probe6 = "fd00:20::/64", "fd00:20::10"
		}
	}
	services, err := r.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, s := range Undeclared(services) {
		keys = append(keys, s.Key("red"))
	}
	if len(services) != 4 || strings.Join(keys, " ") != "red->dmz:tcp/8081 red->dmz/ipv6:tcp/8081" {
		t.Errorf("%d services, hors registre %v", len(services), keys)
	}
	// Un flux couvre les deux familles, le fragment ne le propose qu'une fois.
	fragment := YAMLSuggestion(services, "red")
	if strings.Count(fragment, "to: dmz\n") != 1 || !strings.Contains(fragment, "ports: [8081]") {
		t.Errorf("fragment:\n%s", fragment)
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
