// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package console

import (
	"os"
	"syscall"
)

const virtualTerminal = 0x0004 // ENABLE_VIRTUAL_TERMINAL_PROCESSING

var setConsoleMode = syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")

// openTerminal enables escape sequences on a Windows console, where they are
// off by default in PowerShell 5.1. The code page needs no change: Go writes
// to a console in UTF-16, so accents are right whatever the page.
func openTerminal(f *os.File) (terminal, colorable bool, restore func()) {
	restore = func() {}
	handle := syscall.Handle(f.Fd())
	var mode uint32
	if syscall.GetConsoleMode(handle, &mode) != nil {
		return false, false, restore
	}
	if mode&virtualTerminal != 0 {
		return true, true, restore
	}
	if ok, _, _ := setConsoleMode.Call(uintptr(handle), uintptr(mode|virtualTerminal)); ok == 0 {
		return true, false, restore
	}
	return true, true, func() { _, _, _ = setConsoleMode.Call(uintptr(handle), uintptr(mode)) }
}

// glyphsSupported keeps box drawing for the console. PowerShell 5.1 decodes a
// redirected output with an old code page, which would garble it.
func glyphsSupported(terminal bool) bool { return terminal }
