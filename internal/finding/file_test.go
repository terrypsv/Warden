// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package finding

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteFileReplacesAndRestrictsRights(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rapport été.json")
	if err := os.WriteFile(path, []byte("ancien contenu, plus long que rien"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := NewReport("warden", "test").WriteFile(path); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(raw) {
		t.Errorf("contenu invalide: %s", raw)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Errorf("fichier temporaire oublié: %v %v", entries, err)
	}

	if runtime.GOOS == "windows" {
		t.Skip("Windows n'a pas de droits POSIX, le contrôle 0600 tourne sous Linux et macOS")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("droits = %o, attendu 600", got)
	}
}

func TestWriteFileKeepsLinksAndDevices(t *testing.T) {
	r := NewReport("warden", "test")
	if err := r.WriteFile(os.DevNull); err != nil {
		t.Errorf("périphérique: %v", err)
	}

	dir := t.TempDir()
	target, link := filepath.Join(dir, "cible.json"), filepath.Join(dir, "lien.json")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("liens symboliques indisponibles: %v", err)
	}
	if err := r.WriteFile(link); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("le lien a été remplacé: %v %v", info, err)
	}
	if info, err := os.Stat(target); err != nil || info.Size() == 0 {
		t.Errorf("la cible n'a pas été écrite: %v %v", info, err)
	}
}
