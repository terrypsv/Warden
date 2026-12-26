// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package probe

import "syscall"

// classifyErrno reads the Winsock code. The message text follows the language
// of the system, so matching on it alone would turn a plain refusal into an
// unreadable error on a localised Windows.
func classifyErrno(code syscall.Errno) (Outcome, bool) {
	switch code {
	case 10054, 10061: // WSAECONNRESET, WSAECONNREFUSED
		return OutcomeRefused, true
	case 10051, 10060, 10064, 10065: // réseau injoignable, délai, hôte éteint, hôte injoignable
		return OutcomeFiltered, true
	}
	return "", false
}
