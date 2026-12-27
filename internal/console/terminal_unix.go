// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

//go:build !windows

package console

import "os"

func openTerminal(f *os.File) (terminal, colorable bool, restore func()) {
	info, err := f.Stat()
	terminal = err == nil && info.Mode()&os.ModeCharDevice != 0
	return terminal, terminal && os.Getenv("TERM") != "", func() {}
}
