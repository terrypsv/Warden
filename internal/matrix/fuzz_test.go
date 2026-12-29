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

func TestSignsOfLifeAreValidated(t *testing.T) {
	const base = "version: 1\ndefault: deny\nzones:\n  - {name: a, cidr: 10.0.0.0/24, probe: 10.0.0.1}\n" +
		"  - {name: b, cidr: 10.0.1.0/24, probe: 10.0.1.1, %s}\nflows:\n  - {from: a, to: b, proto: tcp, ports: [443], action: allow}\n"
	for extra, valid := range map[string]bool{
		"witness: 443":                          true,
		"witness: 22":                           false, // aucun flux autorisé n'y mène
		"witness: -1":                           false,
		"witness: 70000":                        false,
		"attested: vue allumée":                 true,
		`attested: "a\nb"`:                      false,
		"attested: " + strings.Repeat("x", 201): false,
	} {
		if _, err := Parse([]byte(fmt.Sprintf(base, extra))); (err == nil) != valid {
			t.Errorf("%.40s: err = %v", extra, err)
		}
	}
}

func TestSecondFamilyIsValidated(t *testing.T) {
	const base = "version: 1\ndefault: deny\nzones:\n  - {name: a, cidr: 10.0.0.0/24, probe: 10.0.0.1}\n  - {%s}\n"
	const v4 = "name: b, cidr: 10.0.1.0/24, probe: 10.0.1.1"
	for zone, valid := range map[string]bool{
		v4 + `, cidr6: "fd00::/64", probe6: "fd00::1"`:     true,
		v4 + `, cidr6: "fd00::/64"`:                        false,
		v4 + `, probe6: "fd00::1"`:                         false,
		v4 + `, cidr6: "fd00::/64", probe6: "fd01::1"`:     false,
		v4 + `, cidr6: 10.0.2.0/24, probe6: 10.0.2.1`:      false,
		`name: b/ipv6, cidr: 10.0.1.0/24, probe: 10.0.1.1`: false,
		`name: b, family: ipv6, cidr: "fd01::/64", probe: "fd01::1", cidr6: "fd00::/64", probe6: "fd00::1"`: false,
	} {
		if _, err := Parse([]byte(fmt.Sprintf(base, zone))); (err == nil) != valid {
			t.Errorf("%s: err = %v", zone, err)
		}
	}
}

func TestCasesCoverBothFamilies(t *testing.T) {
	m, err := Parse([]byte(`
version: 1
default: deny
sweep_ports: [22, 80]
zones:
  - {name: a, cidr: 10.0.0.0/24, probe: 10.0.0.1, cidr6: "fd00:a::/64", probe6: "fd00:a::1"}
  - {name: b, cidr: 10.0.1.0/24, probe: 10.0.1.1, cidr6: "fd00:b::/64", probe6: "fd00:b::1"}
  - {name: c, cidr: 10.0.2.0/24, probe: 10.0.2.1}
flows:
  - {from: a, to: b, proto: tcp, ports: [80], action: allow}
  - {from: a, to: b, proto: udp, ports: [53], action: allow}
  - {from: a, to: b, proto: icmp, action: allow}
`))
	if err != nil {
		t.Fatal(err)
	}
	cases, err := m.Cases("a")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"a->b/ipv6:tcp/22": "fd00:b::1 deny", "a->b/ipv6:tcp/80": "fd00:b::1 allow",
		"a->b:icmp": "10.0.1.1 allow", "a->b:tcp/22": "10.0.1.1 deny", "a->b:tcp/80": "10.0.1.1 allow",
		"a->b:udp/53": "10.0.1.1 allow", "a->c:tcp/22": "10.0.2.1 deny", "a->c:tcp/80": "10.0.2.1 deny",
	}
	for _, c := range cases {
		if got := c.To.Probe + " " + string(c.Expected); want[c.Key] != got {
			t.Errorf("%s: %s, attendu %q", c.Key, got, want[c.Key])
		}
		delete(want, c.Key)
	}
	if len(want) != 0 {
		t.Errorf("contrôles absents: %v", want)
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
