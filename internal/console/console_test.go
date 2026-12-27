// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package console

import (
	"bytes"
	"strings"
	"testing"
)

func TestWidth(t *testing.T) {
	cases := map[string]int{"": 0, "tcp/22": 6, "fermé": 5, "ferme\u0301": 5, "日本": 4, "┃": 1, "a\u200bb": 2}
	for text, want := range cases {
		if got := Width(text); got != want {
			t.Errorf("Width(%q) = %d, attendu %d", text, got, want)
		}
	}
}

// La couleur ne doit rien changer à l'alignement.
func TestTableAlignsWhateverTheColour(t *testing.T) {
	render := func(s Style) string {
		var b bytes.Buffer
		s.Table(&b, "  ", [][]Cell{
			{{Text: "é"}, {Text: "ouvert", Paint: s.Alert}, {Text: "fin", Paint: s.Dim}},
			{{Text: "日本"}, {Text: ""}, {Text: "fin"}},
		})
		return b.String()
	}
	plain := render(Style{})
	if want := "  é     ouvert  fin\n  日本          fin\n"; plain != want {
		t.Errorf("tableau %q, attendu %q", plain, want)
	}
	coloured := render(Style{color: true})
	for _, code := range []string{"\x1b[31m", "\x1b[2m", "\x1b[0m"} {
		if !strings.Contains(coloured, code) {
			t.Errorf("code %q absent", code)
		}
		coloured = strings.ReplaceAll(coloured, code, "")
	}
	if coloured != plain {
		t.Errorf("la couleur décale le tableau: %q", coloured)
	}
}

func TestTableCutsToTheTerminal(t *testing.T) {
	var b bytes.Buffer
	s := Style{width: 40, glyphs: true}
	s.Table(&b, "  ", [][]Cell{{{Text: "tcp/22"}, {Text: strings.Repeat("日", 60)}}})
	line := strings.TrimSuffix(b.String(), "\n")
	if Width(line) > 40 || !strings.HasSuffix(line, "…") {
		t.Errorf("%d colonnes: %q", Width(line), line)
	}
}

func TestNewOutsideATerminal(t *testing.T) {
	for mode, colour := range map[string]bool{"auto": false, "always": true, "never": false} {
		s, restore, err := New(&bytes.Buffer{}, mode)
		restore()
		if err != nil || s.color != colour || s.width != 0 {
			t.Errorf("%s: %+v %v", mode, s, err)
		}
	}
	if _, _, err := New(&bytes.Buffer{}, "rouge"); err == nil {
		t.Error("mode inconnu accepté")
	}
}

func TestGlyphsHaveAnASCIIForm(t *testing.T) {
	for _, b := range []Barrier{Closed, Open, Doubtful} {
		for _, r := range (Style{}).Border("a", b, "b") {
			if r > '~' {
				t.Errorf("glyphe %q sans équivalent ASCII", r)
			}
		}
	}
	if (Style{glyphs: true}).Bar(Open) == (Style{glyphs: true}).Bar(Closed) {
		t.Error("une barrière ouverte et une barrière fermée se confondent")
	}
}

func TestProgressStaysSilentOutsideATerminal(t *testing.T) {
	var b bytes.Buffer
	p := StartProgress(&b, 2, "passages")
	p.Step()
	p.End()
	if b.Len() != 0 {
		t.Errorf("écrit %q", b.String())
	}
}
