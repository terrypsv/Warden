// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/terrypsv/Warden/internal/finding"
	"github.com/terrypsv/Warden/internal/matrix"
	"github.com/terrypsv/Warden/internal/probe"
	"github.com/terrypsv/Warden/internal/verify"
)

// Empreinte de la référence de la suite. Elle ne change que si la référence
// change, jamais pour faire passer un rapport de Warden.
const reference = "c83cc6a1212542a6be992991bde330888274f2ed2c8facca548de26302f5fc0a"

type schema struct {
	Type       string            `json:"type"`
	Required   []string          `json:"required"`
	Properties map[string]schema `json:"properties"`
	Items      *schema           `json:"items"`
	Enum       []string          `json:"enum"`
	Pattern    string            `json:"pattern"`
	Format     string            `json:"format"`
	MinLength  int               `json:"minLength"`
}

func loadSchema(t *testing.T) schema {
	t.Helper()
	raw, err := os.ReadFile("../../docs/constat-1.0.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != reference {
		t.Fatalf("la copie du schéma diffère de la référence de la suite: %x", sum)
	}
	var s schema
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// check couvre les mots du schéma que la référence utilise, et eux seuls.
func (s schema) check(at string, value any) []string {
	var out []string
	wrong := func(format string, a ...any) { out = append(out, at+": "+fmt.Sprintf(format, a...)) }
	switch s.Type {
	case "object":
		object, ok := value.(map[string]any)
		if !ok {
			wrong("objet attendu")
			return out
		}
		for _, name := range s.Required {
			if _, ok := object[name]; !ok {
				wrong("champ %s absent", name)
			}
		}
		for name, sub := range s.Properties {
			if v, ok := object[name]; ok {
				out = append(out, sub.check(at+"."+name, v)...)
			}
		}
	case "array":
		list, ok := value.([]any)
		if !ok {
			wrong("liste attendue")
			return out
		}
		for i, v := range list {
			out = append(out, s.Items.check(fmt.Sprintf("%s[%d]", at, i), v)...)
		}
	case "string":
		text, ok := value.(string)
		if !ok {
			wrong("texte attendu")
			return out
		}
		if len(text) < s.MinLength || s.Enum != nil && !slices.Contains(s.Enum, text) ||
			s.Pattern != "" && !regexp.MustCompile(s.Pattern).MatchString(text) {
			wrong("valeur %q refusée", text)
		}
		if _, err := time.Parse(time.RFC3339, text); s.Format == "date-time" && err != nil {
			wrong("date %q illisible", text)
		}
	case "boolean":
		if _, ok := value.(bool); !ok {
			wrong("booléen attendu")
		}
	default:
		wrong("type %q non couvert par ce test", s.Type)
	}
	return out
}

func checkReport(t *testing.T, raw []byte) {
	t.Helper()
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatal(err)
	}
	for _, problem := range loadSchema(t).check("rapport", value) {
		t.Error(problem)
	}
	var report finding.Report
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	categories := map[string]string{"SEG": "network-segmentation", "DSC": "service-discovery"}
	id := regexp.MustCompile(`^WRD-(SEG|DSC)-\d{4,}$`)
	for _, f := range report.Findings {
		if m := id.FindStringSubmatch(f.ID); m == nil || f.Category != categories[m[1]] {
			t.Errorf("identifiant %q, catégorie %q", f.ID, f.Category)
		}
		if (f.Declared == nil) != (f.Target.Type == "zone") {
			t.Errorf("%s: declared doit accompagner un flux et manquer sur une zone", f.ID)
		}
	}
}

func TestRealReportsFollowTheSuiteSchema(t *testing.T) {
	matrix := matrixFile(t, "deny", service(t, "SSH-2.0-essai\r\n"))
	for name, extra := range map[string][]string{
		"verify":   {"-listener", "-trust-banner"},
		"discover": {"-ports", itoa(service(t, ""))},
	} {
		path := filepath.Join(t.TempDir(), name+".json")
		args := verifyArgs(matrix, path, extra...)
		args[0] = name
		if got := warden(t.Context(), args...); got.code != exitNonCompliant {
			t.Fatalf("%s: %+v", name, got)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		checkReport(t, raw)
	}
}

// Le contrôle lui-même doit savoir refuser.
func TestSchemaCheckRefusesABrokenReport(t *testing.T) {
	s := loadSchema(t)
	for name, raw := range map[string]string{
		"vide":             `{}`,
		"version inconnue": `{"schema_version":"2.0","tool":{"name":"warden","version":"1"},"run":{"id":"a","started_at":"2026-11-05T14:02:00Z","finished_at":"2026-11-05T14:02:00Z","host":"h"},"findings":[]}`,
		"statut inconnu":   `{"schema_version":"1.0","tool":{"name":"warden","version":"1"},"run":{"id":"a","started_at":"2026-11-05T14:02:00Z","finished_at":"2026-11-05T14:02:00Z","host":"h"},"findings":[{"id":"a","title":"b","category":"c","severity":"low","status":"ok","detected_at":"2026-11-05T14:02:00Z"}]}`,
	} {
		var value any
		if err := json.Unmarshal([]byte(raw), &value); err != nil {
			t.Fatal(err)
		}
		if len(s.check("rapport", value)) == 0 {
			t.Errorf("%s: accepté", name)
		}
	}
}

// scripted rend une réponse par port, sans réseau.
type scripted map[int]probe.Result

func (s scripted) Check(_ context.Context, _, proto string, port int) probe.Result {
	if proto != "tcp" {
		return probe.Result{Outcome: probe.OutcomeSkipped, Detail: proto + " non jugé"}
	}
	if res, ok := s[port]; ok {
		return res
	}
	return probe.Result{Outcome: probe.OutcomeFiltered, Detail: "aucune réponse"}
}

// Le rapport complet est figé. Un champ renommé, un texte changé ou un ordre
// différent se voit ici avant d'arriver chez ceux qui lisent ces rapports.
func TestReportIsFrozen(t *testing.T) {
	m, err := matrix.Parse([]byte(`
version: 1
default: deny
sweep_ports: [22, 445, 3389, 9000]
zones:
  - {name: usine, cidr: 10.20.1.0/24, probe: 10.20.1.10}
  - {name: bureau, cidr: 10.20.2.0/24, probe: 10.20.2.10}
flows:
  - from: usine
    to: bureau
    proto: tcp
    ports: [80, 443]
    action: allow
    comment: portail
    references:
      - {framework: MITRE ATT&CK, id: T1021}
  - {from: usine, to: bureau, proto: icmp, action: allow}
`))
	if err != nil {
		t.Fatal(err)
	}
	report, err := (&verify.Runner{
		Matrix: m, Version: "1.0.0-essai",
		Prober: scripted{
			22:   {Outcome: probe.OutcomeOpen, Banner: "SSH-2.0-essai"},
			80:   {Outcome: probe.OutcomeOpen},
			445:  {Outcome: probe.OutcomeRefused, Detail: "refusé"},
			9000: {Outcome: probe.OutcomeError, Detail: "sonde cassée"},
		},
		Options: verify.Options{From: "usine", ListenerRequested: true},
	}).Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	when := time.Date(2026, 11, 5, 14, 2, 0, 0, time.UTC)
	report.Run.ID, report.Run.Host = "9f2c1a4e7b8d0356", "poste-exemple"
	report.Run.StartedAt, report.Run.FinishedAt = when, when
	for i := range report.Findings {
		report.Findings[i].DetectedAt = when
	}
	var out bytes.Buffer
	if err := report.WriteJSON(&out); err != nil {
		t.Fatal(err)
	}
	checkReport(t, out.Bytes())

	path := filepath.Join("testdata", "constats.json")
	if *update {
		if err := os.WriteFile(path, out.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(out.Bytes(), want) {
		return
	}
	got, old := strings.Split(out.String(), "\n"), strings.Split(string(want), "\n")
	for i := range min(len(got), len(old)) {
		if got[i] != old[i] {
			t.Fatalf("ligne %d\nobtenu  %s\nattendu %s", i+1, got[i], old[i])
		}
	}
	t.Fatalf("%d lignes, attendu %d", len(got), len(old))
}
