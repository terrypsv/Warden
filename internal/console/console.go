// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

// Package console holds everything that gives Warden its look: colours,
// glyphs, column widths and the progress line. The reference is a border
// post register, where each line is a crossing and each crossing has a
// barrier: whole when closed, broken when open.
package console

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode"
)

// ColorModes lists the accepted values of the -color option.
const ColorModes = "auto, always ou never"

// Style knows what the output can display.
type Style struct {
	color, glyphs bool
	// width is the number of columns, 0 when nothing must be cut.
	width int
}

// Barrier is the state of a crossing.
type Barrier int

const (
	// Closed means nothing got through.
	Closed Barrier = iota
	// Open means the connection was established.
	Open
	// Doubtful means the observation does not settle the question.
	Doubtful
)

// New reads what w can display. The returned function puts the terminal back
// in the state it was found in.
func New(w io.Writer, mode string) (Style, func(), error) {
	var s Style
	restore := func() {}
	colorable, terminal := false, false
	if f, ok := w.(*os.File); ok {
		terminal, colorable, restore = openTerminal(f)
	}
	switch mode {
	case "auto":
		s.color = colorable && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
	case "always":
		s.color = true
	case "never":
	default:
		return s, restore, fmt.Errorf("-color attend %s, %q reçu", ColorModes, mode)
	}
	s.glyphs = glyphsSupported(terminal)
	if terminal {
		s.width = 80
		if n, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && n >= 40 {
			s.width = n
		}
	}
	return s, restore, nil
}

func (s Style) paint(code, text string) string {
	if !s.color || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

// Bold marks the verdict and the values to look at.
func (s Style) Bold(t string) string { return s.paint("1", t) }

// Dim marks what is secondary.
func (s Style) Dim(t string) string { return s.paint("2", t) }

// Alert marks a proven gap.
func (s Style) Alert(t string) string { return s.paint("31", t) }

// Doubt marks what a human has to settle.
func (s Style) Doubt(t string) string { return s.paint("33", t) }

// Bar draws the barrier of one crossing.
func (s Style) Bar(b Barrier) string {
	whole, broken := "┃", "╏"
	if !s.glyphs {
		whole, broken = "|", ":"
	}
	switch b {
	case Open:
		return broken
	case Doubtful:
		return "?"
	default:
		return whole
	}
}

// Border draws the barrier across the way from one zone to another.
func (s Style) Border(from string, b Barrier, to string) string {
	way := "──"
	if !s.glyphs {
		way = "--"
	}
	return from + " " + way + s.Bar(b) + way + " " + to
}

// Cell is one value of a table and the way to paint it.
type Cell struct {
	Text  string
	Paint func(string) string
}

// Table writes aligned columns. Widths are computed on the text alone, never
// on the colour codes, and the last column is cut to fit the terminal.
func (s Style) Table(w io.Writer, indent string, rows [][]Cell) {
	var widths []int
	for _, row := range rows {
		for i, c := range row {
			if i == len(widths) {
				widths = append(widths, 0)
			}
			widths[i] = max(widths[i], Width(c.Text))
		}
	}
	const gutter = 2
	for _, row := range rows {
		used := Width(indent)
		var line strings.Builder
		line.WriteString(indent)
		pending := 0
		for i, c := range row {
			text := c.Text
			if i == len(row)-1 && s.width > 0 {
				text = s.cut(text, s.width-used)
			}
			if text != "" {
				line.WriteString(strings.Repeat(" ", pending))
				pending = 0
				if c.Paint != nil {
					line.WriteString(c.Paint(text))
				} else {
					line.WriteString(text)
				}
			}
			pending += widths[i] - Width(text) + gutter
			used += widths[i] + gutter
		}
		fmt.Fprintln(w, line.String())
	}
}

// cut shortens text to n columns, with a visible mark.
func (s Style) cut(text string, n int) string {
	if Width(text) <= n {
		return text
	}
	mark := "…"
	if !s.glyphs {
		mark = "..."
	}
	n -= Width(mark)
	used := 0
	for i, r := range text {
		if used += runeWidth(r); used > n {
			return text[:i] + mark
		}
	}
	return text
}

// Width is the number of columns a text takes on screen.
func Width(text string) int {
	n := 0
	for _, r := range text {
		n += runeWidth(r)
	}
	return n
}

// wide lists the blocks drawn on two columns by terminals.
var wide = &unicode.RangeTable{
	R16: []unicode.Range16{
		{Lo: 0x1100, Hi: 0x115f, Stride: 1}, {Lo: 0x2e80, Hi: 0x303e, Stride: 1},
		{Lo: 0x3041, Hi: 0xa4cf, Stride: 1}, {Lo: 0xac00, Hi: 0xd7a3, Stride: 1},
		{Lo: 0xf900, Hi: 0xfaff, Stride: 1}, {Lo: 0xfe30, Hi: 0xfe6f, Stride: 1},
		{Lo: 0xff00, Hi: 0xff60, Stride: 1}, {Lo: 0xffe0, Hi: 0xffe6, Stride: 1},
	},
	R32: []unicode.Range32{
		{Lo: 0x1f300, Hi: 0x1f64f, Stride: 1}, {Lo: 0x1f900, Hi: 0x1f9ff, Stride: 1},
		{Lo: 0x20000, Hi: 0x3fffd, Stride: 1},
	},
}

func runeWidth(r rune) int {
	switch {
	case unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf):
		return 0
	case unicode.Is(wide, r):
		return 2
	default:
		return 1
	}
}

// Count writes a number with its noun in the right form.
func Count(n int, one, many string) string {
	if n < 2 {
		return strconv.Itoa(n) + " " + one
	}
	return strconv.Itoa(n) + " " + many
}
