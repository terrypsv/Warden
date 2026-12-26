// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package probe

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxTokenLen keeps the whole banner, version included, under bannerMaxBytes.
const MaxTokenLen = 64

// CheckToken refuses a token that could not survive the banner round trip. A
// space would be read as the start of the version, and an overlong token
// would be truncated: both leave the zone unconfirmed with no explanation.
func CheckToken(token string) error {
	if token == "" || len(token) > MaxTokenLen {
		return fmt.Errorf("jeton invalide: 1 a %d caracteres attendus, %d recus", MaxTokenLen, len(token))
	}
	for i := range len(token) {
		if token[i] <= ' ' || token[i] > '~' {
			return fmt.Errorf("jeton invalide: caracteres ASCII visibles attendus, sans espace")
		}
	}
	return nil
}

// Visible replaces every character that could act on a terminal instead of
// being displayed by its written form. Banners come from machines Warden does
// not control: printed raw, one could recolour a verdict, erase a line or
// write to the clipboard of whoever reads the report.
func Visible(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case unicode.IsPrint(r):
			b.WriteRune(r)
		case r <= 0xff:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			fmt.Fprintf(&b, "U+%04X", r)
		}
		i += size
	}
	return b.String()
}
