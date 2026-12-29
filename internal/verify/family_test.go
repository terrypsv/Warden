// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package verify

import (
	"context"
	"strings"
	"testing"

	"github.com/terrypsv/Warden/internal/finding"
	"github.com/terrypsv/Warden/internal/matrix"
	"github.com/terrypsv/Warden/internal/probe"
)

const dualMatrix = `
version: 1
default: deny
sweep_ports: [22]
zones:
  - {name: red, cidr: 10.0.1.0/24, probe: 10.0.1.1}
  - {name: lan, cidr: 10.0.2.0/24, probe: 10.0.2.1, cidr6: "fd00:2::/64", probe6: "fd00:2::1"}
flows:
  - {from: red, to: lan, proto: tcp, ports: [443], action: allow}
`

// byHost rend une réponse par adresse, puis par port.
type byHost map[string]map[int]probe.Result

func (b byHost) Check(_ context.Context, host, _ string, port int) probe.Result {
	if res, ok := b[host][port]; ok {
		return res
	}
	return probe.Result{Outcome: probe.OutcomeFiltered}
}

func runDual(t *testing.T, p probe.Prober, listener bool) (map[string]finding.Finding, *finding.Report) {
	t.Helper()
	m, err := matrix.Parse([]byte(dualMatrix))
	if err != nil {
		t.Fatal(err)
	}
	report, err := (&Runner{Matrix: m, Prober: p, Options: Options{From: "red", ListenerRequested: listener}}).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]finding.Finding{}
	for _, f := range report.Findings {
		out[f.Target.Identifier] = f
	}
	return out, report
}

// La raison d'être de la double mesure: le pare-feu filtre SSH en IPv4, et
// personne n'a pensé à la règle IPv6.
func TestLeakOnIPv6AloneIsFound(t *testing.T) {
	open := probe.Result{Outcome: probe.OutcomeOpen}
	got, _ := runDual(t, byHost{
		"10.0.2.1":  {443: open},
		"fd00:2::1": {443: open, 22: open},
	}, false)
	if s := got["red->lan:tcp/22"].Status; s != finding.StatusPass {
		t.Errorf("IPv4: status = %q, attendu pass", s)
	}
	leak := got["red->lan/ipv6:tcp/22"]
	if leak.Status != finding.StatusFail || !strings.Contains(leak.Evidence[0].Data, "dst=fd00:2::1") {
		t.Errorf("IPv6: %+v, attendu une fuite avec son adresse", leak)
	}
	if s := got["red->lan/ipv6:tcp/443"].Status; s != finding.StatusPass {
		t.Errorf("un flux déclaré vaut pour les deux familles: status = %q", s)
	}
}

// Une preuve obtenue sur une famille ne vaut rien pour l'autre.
func TestProofsAreNotSharedAcrossFamilies(t *testing.T) {
	got, report := runDual(t, byHost{
		"10.0.2.1":  {443: {Outcome: probe.OutcomeOpen, ListenerConfirmed: true}, 22: {Outcome: probe.OutcomeRefused}},
		"fd00:2::1": {443: {Outcome: probe.OutcomeRefused}},
	}, true)
	if zones := StrictZones(report); len(zones) != 1 || zones[0] != "lan" {
		t.Errorf("zones strictes = %v, attendu lan seule", zones)
	}
	if s := got["red->lan:tcp/22"].Status; s != finding.StatusPass {
		t.Errorf("IPv4 strict: status = %q, attendu pass", s)
	}
	if s := got["red->lan/ipv6:tcp/22"].Status; s != finding.StatusReview {
		t.Errorf("IPv6 sans signe de vie: status = %q, attendu review", s)
	}
	if got["lan/ipv6"].Target.Type != "zone" {
		t.Error("l'absence d'écouteur en IPv6 doit être signalée")
	}
	if ctx := report.Run.Context; ctx["proven_zones"] != "lan" || ctx["unproven_zones"] != "lan/ipv6" {
		t.Errorf("contexte = %v", ctx)
	}
}
