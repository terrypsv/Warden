// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package matrix

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/terrypsv/Warden/internal/pool"
)

func TestParseRejectsAmbiguousDocuments(t *testing.T) {
	cases := map[string]string{
		"second document": validYAML + "\n---\nversion: 1\n",
		"nom piégé":       strings.Replace(validYAML, "name: ", `name: "\e[2J" #`, 1),
	}
	for name, raw := range cases {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s: accepté", name)
		}
	}
}

func TestLoadRejectsOversizedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "matrice.yaml")
	if err := os.WriteFile(path, []byte(validYAML+strings.Repeat("#", maxFileSize)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "dépasse") {
		t.Errorf("err = %v", err)
	}
}

func TestCasesRefusesAnOversizedRun(t *testing.T) {
	m := &Matrix{Version: SchemaVersion, Default: ActionDeny, SweepPorts: make([]int, 65535)}
	for i := range m.SweepPorts {
		m.SweepPorts[i] = i + 1
	}
	for i := range 3 {
		m.Zones = append(m.Zones, Zone{
			Name: fmt.Sprint("z", i), CIDR: fmt.Sprintf("10.0.%d.0/24", i), Probe: fmt.Sprintf("10.0.%d.1", i),
		})
	}
	if _, err := m.Cases("z0"); err == nil {
		t.Errorf("plus de %d contrôles acceptés", pool.MaxChecks)
	}
	m.Zones = m.Zones[:2]
	if cases, err := m.Cases("z0"); err != nil || len(cases) != 65535 {
		t.Errorf("une plage complète vers une zone doit passer: %d, %v", len(cases), err)
	}
}

func FuzzParseMatrix(f *testing.F) {
	for _, seed := range []string{
		"", "version: 1", validYAML, validYAML + "\n---\n{}", "a: &a [*a]",
		"version: 1\ndefault: deny\nzones: [{name: a, cidr: ::/0, probe: ::1, family: ipv6}, {}]",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		m, err := Parse(raw)
		if err != nil {
			return
		}
		// Une matrice acceptée doit pouvoir être développée depuis chaque
		// zone, sans contrôle en double.
		for _, z := range m.Zones[:min(len(m.Zones), 4)] {
			cases, err := m.Cases(z.Name)
			if err != nil {
				continue
			}
			seen := make(map[string]bool, len(cases))
			for _, c := range cases {
				if seen[c.Key] || c.To.Name == z.Name {
					t.Fatalf("contrôle en double ou vers sa propre zone: %s", c.Key)
				}
				seen[c.Key] = true
			}
		}
	})
}
