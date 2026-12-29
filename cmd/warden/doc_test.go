// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/terrypsv/Warden/internal/matrix"
)

func read(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(raw), "\r\n", "\n")
}

// Le manuel et le README suivent les options réelles, dans les deux sens.
func TestDocumentationListsEveryOption(t *testing.T) {
	manual := strings.ReplaceAll(read(t, "../../docs/warden.1"), `\-`, "-")
	readme := read(t, "../../README.md")

	var real []string
	option := regexp.MustCompile(`(?m)^  (-[a-z-]+)`)
	for _, name := range []string{"validate", "plan", "secret", "listen", "preflight", "verify", "discover"} {
		if !strings.Contains(manual, ".B "+name+"\n") {
			t.Errorf("la commande %s manque au manuel", name)
		}
		for _, m := range option.FindAllStringSubmatch(warden(t.Context(), name, "-h").out, -1) {
			real = append(real, m[1])
		}
	}
	slices.Sort(real)
	real = slices.Compact(real)
	if len(real) < 15 {
		t.Fatalf("%d options lues dans l'aide, l'extraction est cassée", len(real))
	}

	_, options, _ := strings.Cut(manual, ".SH OPTIONS\n")
	options, _, _ = strings.Cut(options, "\n.SH ")
	var documented []string
	for _, m := range regexp.MustCompile(`(?m)^\.TP\n\.BI? (-[a-z-]+)`).FindAllStringSubmatch(options, -1) {
		documented = append(documented, m[1])
	}
	slices.Sort(documented)
	if !slices.Equal(real, documented) {
		t.Errorf("options réelles    %v\noptions du manuel  %v", real, documented)
	}
	for _, name := range real {
		if !strings.Contains(readme, "`"+name+"`") && !strings.Contains(readme, "`"+name+" ") {
			t.Errorf("l'option %s manque au README", name)
		}
	}
}

// Une matrice donnée en exemple doit être acceptée telle quelle.
func TestDocumentedMatrixIsValid(t *testing.T) {
	doc := read(t, "../../docs/CAMPAGNE.md")
	_, block, found := strings.Cut(doc, "```yaml\n")
	block, _, closed := strings.Cut(block, "```")
	if !found || !closed {
		t.Fatal("matrice introuvable dans la campagne")
	}
	if _, err := matrix.Parse([]byte(block)); err != nil {
		t.Error(err)
	}
	if !strings.Contains(read(t, "../../scripts/banc.sh"), block) {
		t.Error("la matrice de la campagne n'est plus celle du banc")
	}
}
