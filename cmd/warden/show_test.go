// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/terrypsv/Warden/internal/discover"
	"github.com/terrypsv/Warden/internal/finding"
	"github.com/terrypsv/Warden/internal/matrix"
	"github.com/terrypsv/Warden/internal/verify"
)

var update = flag.Bool("update", false, "réécrire les sorties de référence")

func golden(t *testing.T, name string, show func(*app)) {
	t.Helper()
	var out bytes.Buffer
	show(&app{out: &out})
	path := filepath.Join("testdata", name+".txt")
	if *update {
		if err := os.WriteFile(path, out.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), want) {
		t.Errorf("%s a changé, relire puis relancer avec -update\n%s", path, out.String())
	}
	for i, line := range bytes.Split(out.Bytes(), []byte("\n")) {
		if n := len([]rune(string(line))); n > 80 {
			t.Errorf("ligne %d, %d colonnes", i+1, n)
		}
	}
}

func fixedReport(findings ...finding.Finding) *finding.Report {
	r := finding.NewReport("warden", version)
	r.Run.ID = "9f2c1a4e7b8d0356"
	r.Run.StartedAt = time.Date(2026, 11, 5, 14, 2, 0, 0, time.Local)
	for _, f := range findings {
		r.Add(f)
	}
	r.Finish()
	return r
}

func flow(id string, status finding.Status, severity finding.Severity, target, expected, observed string) finding.Finding {
	return finding.Finding{ID: id, Status: status, Severity: severity, Expected: expected, Observed: observed,
		Target: finding.Target{Type: "flow", Identifier: target}}
}

func TestShowVerify(t *testing.T) {
	leaking := fixedReport(
		flow("1", finding.StatusFail, finding.SeverityCritical, "usine->bureau:tcp/3389", "deny", "open (service tiers)"),
		flow("2", finding.StatusFail, finding.SeverityCritical, "usine->bureau:tcp/22", "deny", "open (écouteur Warden)"),
		flow("3", finding.StatusFail, finding.SeverityHigh, "usine->bureau:tcp/8080", "deny", "open (service tiers)"),
		flow("4", finding.StatusFail, finding.SeverityMedium, "usine->bureau:tcp/443", "allow", "filtered (dial tcp4: i/o timeout)"),
		flow("5", finding.StatusReview, finding.SeverityMedium, "usine->invités:tcp/445", "deny", "refused (dial tcp4: refused)"),
		flow("6", finding.StatusSkipped, finding.SeverityInfo, "usine->invités:udp/53", "allow", "skipped (udp)"),
		flow("7", finding.StatusPass, finding.SeverityInfo, "usine->serveurs:tcp/22", "deny", "filtered (dial tcp4: i/o timeout)"),
	)
	golden(t, "verify-ecarts", func(a *app) { a.showVerify(leaking, "usine", false, "rapport.json") })

	leaking.Run.Context["strict_zones"] = "bureau"
	golden(t, "verify-strict", func(a *app) { a.showVerify(leaking, "usine", true, "") })

	quiet := func(id, target string, status finding.Status, reason string) finding.Finding {
		f := flow(id, status, finding.SeverityLow, target, "deny", "filtered (dial tcp4: i/o timeout)")
		f.Evidence = []finding.Evidence{{Type: verify.LivenessEvidence, Data: reason}}
		return f
	}
	silent := fixedReport(
		quiet("1", "usine->bureau:tcp/22", finding.StatusReview, "tcp/443 ne répondait plus après la mesure"),
		quiet("2", "usine->bureau:tcp/445", finding.StatusReview, "tcp/443 ne répondait plus après la mesure"),
		quiet("3", "usine->serveurs:tcp/22", finding.StatusPass, "attestation"),
	)
	silent.Run.Context["attested_zones"] = "serveurs"
	golden(t, "verify-silence", func(a *app) { a.showVerify(silent, "usine", false, "") })

	dual := fixedReport(
		quiet("1", "usine->bureau:tcp/22", finding.StatusPass, "tcp/443 ouvert"),
		flow("2", finding.StatusFail, finding.SeverityCritical, "usine->bureau/ipv6:tcp/22", "deny", "open (service tiers)"),
		flow("3", finding.StatusError, finding.SeverityInfo, "usine->serveurs/ipv6:tcp/22", "deny", "error (aucune route vers fd00:3::1)"),
		flow("4", finding.StatusError, finding.SeverityInfo, "usine->serveurs/ipv6:tcp/80", "deny", "error (aucune route vers fd00:3::1)"),
	)
	golden(t, "verify-double-pile", func(a *app) { a.showVerify(dual, "usine", false, "") })

	clean := fixedReport(flow("1", finding.StatusPass, finding.SeverityInfo, "usine->bureau:tcp/22", "deny", "filtered (x)"))
	golden(t, "verify-conforme", func(a *app) { a.showVerify(clean, "usine", false, "") })
}

// L'ordre ne dépend ni du nombre d'écarts ni de leur ordre d'arrivée.
func TestGapsAreOrderedWorstFirst(t *testing.T) {
	var all []finding.Finding
	for port := 200; port > 0; port-- {
		severity, status := severityOrder[port%4], statusOrder[port%2]
		all = append(all, flow(strconv.Itoa(port), status, severity, "a->b:tcp/"+strconv.Itoa(port), "deny", "open (x)"))
	}
	r := &finding.Report{Findings: all}
	gaps := frontiers(r, "a")[0].gaps
	key := func(c crossing) int {
		return slices.Index(statusOrder, c.Status)*10000 + slices.Index(severityOrder, c.Severity)*1000 + c.port
	}
	if len(gaps) != 200 || !slices.IsSortedFunc(gaps, func(x, y crossing) int { return key(x) - key(y) }) {
		t.Errorf("%d écarts mal ordonnés", len(gaps))
	}
}

func TestShowPlan(t *testing.T) {
	m, err := matrix.Load("../../configs/matrix.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cases, err := m.Cases("lan")
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "plan", func(a *app) { a.showPlan(cases, "lan") })
}

func TestShowPreflight(t *testing.T) {
	statuses := []verify.ZoneStatus{
		{Zone: "bureau", Confirmed: true, Port: 443, Version: version, Tried: 3},
		{Zone: "invités", Tried: 14},
		{Zone: "serveurs", Confirmed: true, Port: 135, Version: "1.2.1", Tried: 1},
	}
	golden(t, "preflight", func(a *app) {
		if missing := a.showPreflight(statuses, "usine", true); missing != 1 {
			t.Errorf("%d zone manquante, attendu 1", missing)
		}
	})
}

func TestShowDiscover(t *testing.T) {
	services := []discover.Service{
		{Zone: "bureau", Port: 22, Banner: "SSH-2.0-OpenSSH_9.6"},
		{Zone: "bureau", Port: 80, Declared: true, Action: matrix.ActionAllow},
		{Zone: "bureau", Port: 443, ListenerConfirmed: true},
		{Zone: "serveurs", Port: 5432, Declared: true, Action: matrix.ActionDeny},
	}
	golden(t, "discover", func(a *app) { a.showDiscover(services, "usine", 134, fixedReport(), "decouverte.json") })
	golden(t, "discover-vide", func(a *app) { a.showDiscover(nil, "usine", 134, fixedReport(), "") })
}

func TestHelpFitsTheScreen(t *testing.T) {
	golden(t, "aide", func(a *app) { usage(a.out) })
	var out bytes.Buffer
	usage(&out)
	if n := bytes.Count(out.Bytes(), []byte("\n")); n > 24 {
		t.Errorf("%d lignes, 24 au plus", n)
	}
}

func TestOptionErrorsAreWorded(t *testing.T) {
	for want, args := range map[string][]string{
		"option inconnue -zone":                {"plan", "-zone", "x"},
		"l'option -from attend une valeur":     {"plan", "-from"},
		`valeur "vite" invalide pour -timeout`: {"verify", "-timeout", "vite"},
	} {
		if got := warden(t.Context(), args...); got.code != exitUsage || !strings.Contains(got.errOut, want) {
			t.Errorf("%v: %+v", args, got)
		}
	}
}

// La ligne de -brief est lue par des scripts: ni couleur ni changement.
func TestBriefLineIsAContract(t *testing.T) {
	matrix := matrixFile(t, "deny", service(t, ""))
	got := warden(t.Context(), "verify", "-matrix", matrix, "-from", "source", "-no-locality-check", "-brief", "-color", "always")
	if !regexp.MustCompile(`^warden \S+ zone=source strict= fail=1 review=0 pass=0 skipped=0 error=0\n$`).MatchString(got.out) {
		t.Errorf("ligne brève modifiée: %q", got.out)
	}
}
