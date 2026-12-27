// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

//go:build !windows

package console

import (
	"cmp"
	"os"
	"strings"
)

func openTerminal(f *os.File) (terminal, colorable bool, restore func()) {
	info, err := f.Stat()
	terminal = err == nil && info.Mode()&os.ModeCharDevice != 0
	return terminal, terminal && os.Getenv("TERM") != "", func() {}
}

// glyphsSupported follows the locale, redirected or not: a file written on a
// UTF-8 system is read on it.
func glyphsSupported(bool) bool {
	locale := strings.ToLower(cmp.Or(os.Getenv("LC_ALL"), os.Getenv("LC_CTYPE"), os.Getenv("LANG")))
	return strings.Contains(locale, "utf-8") || strings.Contains(locale, "utf8")
}
