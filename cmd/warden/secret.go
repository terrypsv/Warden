// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/terrypsv/Warden/internal/probe"
)

const secretEnv = "WARDEN_SECRET"

// proofFlags are the options shared by every command that meets a listener.
type proofFlags struct {
	secretFile, token *string
}

func addProofFlags(fs *flag.FlagSet) proofFlags {
	return proofFlags{
		secretFile: fs.String("secret-file", "", "fichier du secret de campagne, sinon la variable "+secretEnv),
		token:      fs.String("token", "", "jeton de l'ancienne bannière, sans preuve"),
	}
}

// load returns the campaign secret, empty when none was given. The option
// comes before the environment, and never holds the secret itself: arguments
// are visible to every account of the machine.
func (p proofFlags) load() (string, error) {
	if *p.token != "" {
		if *p.secretFile != "" {
			return "", usagef("-token et -secret-file s'excluent, garder le secret")
		}
		if err := probe.CheckToken(*p.token); err != nil {
			return "", usageError{err}
		}
		return "", nil
	}
	secret := strings.TrimSpace(os.Getenv(secretEnv))
	if *p.secretFile != "" {
		var err error
		if secret, err = readSecret(*p.secretFile); err != nil {
			return "", err
		}
	}
	if secret == "" {
		return "", nil
	}
	if err := probe.CheckSecret(secret); err != nil {
		return "", usageError{err}
	}
	return secret, nil
}

func readSecret(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- le chemin vient de l'operateur, avec ses propres droits
	if err != nil {
		return "", fmt.Errorf("lecture du secret : %w", err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("lecture du secret : %w", err)
	}
	if runtime.GOOS != "windows" && info.Mode().IsRegular() && info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("le secret %s est lisible par d'autres comptes, lancer chmod 600", quoted(path))
	}
	raw, err := io.ReadAll(io.LimitReader(f, 2*probe.MaxSecretLen))
	if err != nil {
		return "", fmt.Errorf("lecture du secret : %w", err)
	}
	secret := strings.TrimSpace(string(raw))
	if secret == "" {
		return "", fmt.Errorf("le secret %s est vide", quoted(path))
	}
	return secret, nil
}

// secret creates the file both sides share. It never overwrites one: the
// listeners already running would stop being recognised.
func (a *app) secret(args []string) error {
	fs := flag.NewFlagSet("secret", flag.ContinueOnError)
	out := fs.String("out", "", "fichier à créer")
	if err := a.parse(fs, args); err != nil {
		return err
	}
	if *out == "" {
		return usagef("-out est obligatoire")
	}
	secret, err := probe.NewSecret()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- le chemin vient de l'operateur, avec ses propres droits
	if err != nil {
		return fmt.Errorf("création du secret : %w", err)
	}
	if _, err := f.WriteString(secret + "\n"); err != nil {
		_ = f.Close()
		return fmt.Errorf("écriture du secret : %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("écriture du secret : %w", err)
	}
	fmt.Fprintf(a.out, "Secret créé dans %s. Le copier par un canal sûr dans chaque zone cible.\n", quoted(*out))
	return nil
}
