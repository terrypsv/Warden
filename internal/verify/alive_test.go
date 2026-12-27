// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package verify

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/terrypsv/Warden/internal/finding"
	"github.com/terrypsv/Warden/internal/matrix"
	"github.com/terrypsv/Warden/internal/probe"
)

// dyingProber answers on port 80 for a number of calls, then goes silent like
// a machine that is switched off. Every other port is silent.
type dyingProber struct {
	mu    sync.Mutex
	calls int
	lives int
}

func (d *dyingProber) Check(_ context.Context, _, _ string, port int) probe.Result {
	d.mu.Lock()
	defer d.mu.Unlock()
	if port == 80 {
		if d.calls++; d.calls <= d.lives {
			return probe.Result{Outcome: probe.OutcomeOpen}
		}
	}
	return probe.Result{Outcome: probe.OutcomeFiltered}
}

func verdictOn445(t *testing.T, extra string, p probe.Prober) (finding.Finding, *finding.Report) {
	t.Helper()
	m, err := matrix.Parse([]byte(strings.Replace(testMatrix, "    probe: 10.10.10.50\n", "    probe: 10.10.10.50\n"+extra, 1)))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	report, err := (&Runner{Matrix: m, Prober: p, Options: Options{From: "red"}}).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, f := range report.Findings {
		if f.Target.Identifier == "red->lan:tcp/445" {
			return f, report
		}
	}
	t.Fatal("contrôle 445 absent")
	return finding.Finding{}, nil
}

func TestSilenceNeedsASignOfLife(t *testing.T) {
	const witness, attested = "    witness: 80\n", "    attested: console vérifiée le 5 novembre\n"
	cases := []struct {
		name, extra string
		lives       int
		status      finding.Status
		reason      string
	}{
		{"port ouvert pendant et après", "", 99, finding.StatusPass, "pendant et après"},
		{"port ouvert puis perdu", "", 1, finding.StatusReview, "plus après"},
		{"rien ne répond", "", 0, finding.StatusReview, "aucun port"},
		{"témoin vivant", witness, 99, finding.StatusPass, "avant et après"},
		{"témoin absent au départ", witness, 0, finding.StatusReview, "pas avant"},
		{"témoin perdu en route", witness, 2, finding.StatusReview, "plus après"},
		{"zone isolée attestée", attested, 0, finding.StatusPass, "console vérifiée"},
		{"une attestation ne couvre pas une cible perdue", attested, 1, finding.StatusReview, "plus après"},
		{"une attestation ne couvre pas un témoin muet", witness + attested, 0, finding.StatusReview, "pas avant"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f, report := verdictOn445(t, c.extra, &dyingProber{lives: c.lives})
			last := f.Evidence[len(f.Evidence)-1]
			if f.Status != c.status || last.Type != LivenessEvidence || !strings.Contains(last.Data, c.reason) {
				t.Errorf("status %q, preuve %+v, attendu %q et %q", f.Status, last, c.status, c.reason)
			}
			if unproven := report.Run.Context["unproven_zones"] == "lan"; unproven != (c.status == finding.StatusReview) {
				t.Errorf("contexte = %v", report.Run.Context)
			}
		})
	}
}

// Un RST peut venir du pare-feu: il ne prouve pas que la cible est allumée.
func TestAResetIsNotASignOfLife(t *testing.T) {
	f, _ := verdictOn445(t, "", fakeProber{
		byPort:   map[int]probe.Result{80: {Outcome: probe.OutcomeRefused}},
		fallback: probe.Result{Outcome: probe.OutcomeFiltered},
	})
	if f.Status != finding.StatusReview {
		t.Errorf("status = %q, attendu review", f.Status)
	}
}

// Depuis une zone que la matrice n'autorise pas à joindre le témoin, son
// silence est normal et ne doit pas compter contre la cible.
func TestWitnessOnlyBindsAllowedSources(t *testing.T) {
	m, err := matrix.Parse([]byte(`
version: 1
default: deny
sweep_ports: [445]
zones:
  - {name: red, cidr: 10.10.30.0/24, probe: 10.10.30.50}
  - {name: dmz, cidr: 10.10.20.0/24, probe: 10.10.20.50}
  - {name: lan, cidr: 10.10.10.0/24, probe: 10.10.10.50, witness: 80, attested: vue allumée}
flows:
  - {from: dmz, to: lan, proto: tcp, ports: [80], action: allow}
`))
	if err != nil {
		t.Fatal(err)
	}
	report, err := (&Runner{Matrix: m, Prober: &dyingProber{}, Options: Options{From: "red"}}).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := AttestedZones(report); len(got) != 1 || got[0] != "lan" {
		t.Errorf("zones attestées = %v, attendu lan", got)
	}
}
