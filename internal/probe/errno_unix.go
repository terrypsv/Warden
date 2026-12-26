// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

//go:build !windows

package probe

import "syscall"

func classifyErrno(code syscall.Errno) (Outcome, bool) {
	switch code {
	case syscall.ECONNREFUSED, syscall.ECONNRESET:
		return OutcomeRefused, true
	case syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.EHOSTDOWN, syscall.ETIMEDOUT:
		return OutcomeFiltered, true
	}
	return "", false
}
