// Copyright (c) 2026 Terry Passave. All rights reserved.
// Proprietary and confidential. Unauthorized use is prohibited.

package verify

import (
	"context"
	"strings"
	"testing"

	"github.com/terrypsv/Warden/internal/finding"
	"github.com/terrypsv/Warden/internal/matrix"
	"github.com/terrypsv/Warden/internal/probe"
)

// fakeProber returns a scripted result per port, which lets the verdict logic
// be tested without a network.
type fakeProber struct {
	byPort   map[int]probe.Result
	fallback probe.Result
}

func (f fakeProber) Check(_ context.Context, _, _ string, port int) probe.Result {
	if res, ok := f.byPort[port]; ok {
		return res
	}
	return f.fallback
}

const testMatrix = `
version: 1
default: deny
sweep_ports: [445]
zones:
  - name: red
    cidr: 10.10.30.0/24
    probe: 10.10.30.50
  - name: lan
    cidr: 10.10.10.0/24
    probe: 10.10.10.50
flows:
  - from: red
    to: lan
    proto: tcp
    ports: [80]
    action: allow
`

func newRunner(t *testing.T, p probe.Prober, listenerRequested bool) *Runner {
	t.Helper()
	m, err := matrix.Parse([]byte(testMatrix))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return &Runner{
		Matrix:  m,
		Prober:  p,
		Version: "1.2.3",
		Options: Options{From: "red", Parallel: 4, ListenerRequested: listenerRequested},
	}
}

func run(t *testing.T, p probe.Prober, listenerRequested bool) (*finding.Report, map[string]finding.Finding) {
	t.Helper()
	report, err := newRunner(t, p, listenerRequested).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	out := make(map[string]finding.Finding, len(report.Findings))
	for _, f := range report.Findings {
		out[f.Target.Identifier] = f
	}
	return report, out
}

// confirmedProber simulates a warden listener answering on 80 and nothing
// listening on 445.
func confirmedProber(listenerVersion string) fakeProber {
	return fakeProber{
		byPort: map[int]probe.Result{
			80: {
				Outcome:           probe.OutcomeOpen,
				ListenerConfirmed: true,
				ListenerVersion:   listenerVersion,
				Banner:            probe.Banner("abc", listenerVersion),
			},
			445: {Outcome: probe.OutcomeRefused},
		},
	}
}

// unconfirmedProber simulates a real service on 80 that says nothing, so no
// listener can be proven anywhere.
func unconfirmedProber() fakeProber {
	return fakeProber{
		byPort: map[int]probe.Result{
			80:  {Outcome: probe.OutcomeOpen},
			445: {Outcome: probe.OutcomeRefused},
		},
	}
}

func TestPreflightConfirmsZone(t *testing.T) {
	statuses, err := newRunner(t, confirmedProber("1.2.3"), false).Preflight(context.Background())
	if err != nil {
		t.Fatalf("Preflight: %v", err)
	}
	if len(statuses) != 1 {
		t.Fatalf("zones = %d, want 1", len(statuses))
	}
	st := statuses[0]
	if !st.Confirmed || st.Zone != "lan" || st.Port != 80 || st.Version != "1.2.3" {
		t.Fatalf("status = %+v", st)
	}
}

func TestPreflightReportsMissingListener(t *testing.T) {
	statuses, err := newRunner(t, unconfirmedProber(), false).Preflight(context.Background())
	if err != nil {
		t.Fatalf("Preflight: %v", err)
	}
	if statuses[0].Confirmed {
		t.Fatal("aucun ecouteur ne repond, la zone ne doit pas etre confirmee")
	}
	if statuses[0].Tried == 0 {
		t.Error("Preflight doit avoir tente au moins un port")
	}
}

func TestStrictAppliesOnlyWhenListenerProven(t *testing.T) {
	report, got := run(t, confirmedProber("1.2.3"), true)

	if zones := StrictZones(report); len(zones) != 1 || zones[0] != "lan" {
		t.Fatalf("strict zones = %v, want [lan]", zones)
	}
	if s := got["red->lan:tcp/445"].Status; s != finding.StatusPass {
		t.Errorf("ecouteur confirme, RST sur flux interdit: status = %q, want pass", s)
	}
}

func TestStrictRequestedWithoutProofStaysBlind(t *testing.T) {
	report, got := run(t, unconfirmedProber(), true)

	if zones := StrictZones(report); len(zones) != 0 {
		t.Fatalf("strict zones = %v, want vide", zones)
	}
	if s := got["red->lan:tcp/445"].Status; s != finding.StatusReview {
		t.Errorf("sans preuve d'ecouteur, RST doit rester ambigu: status = %q, want review", s)
	}
	zoneFinding, ok := got["lan"]
	if !ok {
		t.Fatal("aucun constat sur la zone non confirmee")
	}
	if zoneFinding.Status != finding.StatusReview {
		t.Errorf("constat de zone: status = %q, want review", zoneFinding.Status)
	}
}

func TestVersionDriftIsReported(t *testing.T) {
	_, got := run(t, confirmedProber("0.9.0"), true)

	drift, ok := got["lan"]
	if !ok {
		t.Fatal("aucun constat sur l'ecart de version")
	}
	if drift.Status != finding.StatusReview || drift.Observed != "0.9.0" || drift.Expected != "1.2.3" {
		t.Fatalf("constat = %+v", drift)
	}
}

func TestMatchingVersionsProduceNoDrift(t *testing.T) {
	_, got := run(t, confirmedProber("1.2.3"), true)
	if _, ok := got["lan"]; ok {
		t.Fatal("aucun constat de zone ne devrait etre emis quand tout concorde")
	}
}

func TestOpenOnDeniedFlowIsCriticalLeak(t *testing.T) {
	_, got := run(t, fakeProber{fallback: probe.Result{Outcome: probe.OutcomeOpen}}, false)

	leak, ok := got["red->lan:tcp/445"]
	if !ok {
		t.Fatal("controle red->lan:tcp/445 absent")
	}
	if leak.Status != finding.StatusFail || leak.Severity != finding.SeverityCritical {
		t.Errorf("constat = %q / %q, want fail / critical", leak.Status, leak.Severity)
	}
	if leak.Declared == nil || *leak.Declared {
		t.Error("445 n'est pas declare dans la matrice")
	}
	if got["red->lan:tcp/80"].Status != finding.StatusPass {
		t.Error("flux autorise joignable devrait passer")
	}
}

// Le flux interdit et silencieux est couvert par alive_test.go.
func TestFilteredMeansBrokenAllow(t *testing.T) {
	_, got := run(t, fakeProber{fallback: probe.Result{Outcome: probe.OutcomeFiltered}}, false)
	broken := got["red->lan:tcp/80"]
	if broken.Status != finding.StatusFail || broken.Severity != finding.SeverityMedium {
		t.Errorf("flux autorise bloque: %q / %q, want fail / medium", broken.Status, broken.Severity)
	}
	if !strings.Contains(broken.Remediation, "allumée") {
		t.Errorf("remédiation = %q, elle doit parler de la cible avant le pare-feu", broken.Remediation)
	}
}

func TestObservedDistinguishesListenerFromService(t *testing.T) {
	_, got := run(t, confirmedProber("1.2.3"), true)
	if got["red->lan:tcp/80"].Observed != "open (écouteur Warden)" {
		t.Errorf("observed = %q", got["red->lan:tcp/80"].Observed)
	}

	_, got = run(t, unconfirmedProber(), true)
	if got["red->lan:tcp/80"].Observed != "open (service tiers)" {
		t.Errorf("observed = %q", got["red->lan:tcp/80"].Observed)
	}
}

func TestSkippedProtocolsAreReportedAsSkipped(t *testing.T) {
	_, got := run(t, fakeProber{fallback: probe.Result{Outcome: probe.OutcomeSkipped}}, false)
	for key, f := range got {
		if f.Status != finding.StatusSkipped {
			t.Errorf("%s: status = %q, want skipped", key, f.Status)
		}
	}
}

func TestRunRejectsMissingSetup(t *testing.T) {
	if _, err := (&Runner{}).Run(context.Background()); err == nil {
		t.Fatal("Run sans matrice devrait echouer")
	}
	if _, err := (&Runner{}).Preflight(context.Background()); err == nil {
		t.Fatal("Preflight sans matrice devrait echouer")
	}
}
