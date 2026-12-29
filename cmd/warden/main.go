// Copyright (c) 2026 Terry Passave. All rights reserved.
// Proprietary and confidential. Unauthorized use is prohibited.

// Command warden validates network segmentation against a declared flow
// matrix.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/terrypsv/Warden/internal/console"
	"github.com/terrypsv/Warden/internal/discover"
	"github.com/terrypsv/Warden/internal/finding"
	"github.com/terrypsv/Warden/internal/listen"
	"github.com/terrypsv/Warden/internal/locality"
	"github.com/terrypsv/Warden/internal/matrix"
	"github.com/terrypsv/Warden/internal/pool"
	"github.com/terrypsv/Warden/internal/probe"
	"github.com/terrypsv/Warden/internal/verify"
)

// version is injected at build time from the git tag via -ldflags. An
// untagged build says so rather than claiming a release number it does not
// carry: a binary that lies about its own version is worse than one that
// admits it was built locally.
var version = "dev"

// Exit codes are part of the interface: CI and cron depend on them.
const (
	exitOK           = 0
	exitUsage        = 1
	exitRuntime      = 2
	exitNonCompliant = 3
	exitInterrupted  = 130
)

// usageError marks a mistake in the command line, as opposed to a failure of
// the measurement: the two have distinct exit codes.
type usageError struct{ error }

func usagef(format string, a ...any) error {
	return usageError{fmt.Errorf(format, a...)}
}

// app carries the output streams so every subcommand can be tested whole,
// exit code included.
type app struct {
	out, errOut io.Writer
	style       console.Style
	restore     func()
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// A second Ctrl+C kills the process instead of waiting for the probes.
	context.AfterFunc(ctx, stop)
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, out, errOut io.Writer) int {
	a := &app{out: out, errOut: errOut, restore: func() {}}
	defer func() { a.restore() }()
	if len(args) == 0 {
		usage(errOut)
		return exitUsage
	}

	var err error
	code := exitOK
	name, rest := args[0], args[1:]

	switch name {
	case "version", "-v", "--version":
		fmt.Fprintf(out, "Warden %s par Terry PASSAVE\n", version)
	case "validate":
		err = a.validate(rest)
	case "plan":
		err = a.plan(rest)
	case "preflight":
		code, err = a.preflight(ctx, rest)
	case "discover":
		code, err = a.discover(ctx, rest)
	case "verify":
		code, err = a.verify(ctx, rest)
	case "secret":
		err = a.secret(rest)
	case "listen":
		err = a.listen(ctx, rest)
	case "help", "-h", "--help":
		usage(out)
	default:
		fmt.Fprintf(errOut, "Commande inconnue, %q.\nAide : warden help\n", name)
		return exitUsage
	}

	var misuse usageError
	switch {
	case err == nil:
		return code
	case errors.Is(err, flag.ErrHelp):
		return exitOK
	case errors.As(err, &misuse):
		fmt.Fprintf(errOut, "Erreur : %v\nAide : warden %s -h\n", err, name)
		return exitUsage
	case errors.Is(err, context.Canceled):
		fmt.Fprintln(errOut, "Mesure interrompue, aucun verdict rendu, aucun rapport écrit.")
		return exitInterrupted
	default:
		fmt.Fprintf(errOut, "Erreur : %v\n", err)
		return exitRuntime
	}
}

// parse reads the options of one subcommand. A stray argument is refused:
// the flag package stops at the first one, so every option after it would be
// dropped in silence.
func (a *app) parse(fs *flag.FlagSet, args []string) error {
	fs.SetOutput(io.Discard)
	color := fs.String("color", "auto", "couleur, "+console.ColorModes)
	err := fs.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintf(a.out, "Options de warden %s\n", fs.Name())
		fs.SetOutput(a.out)
		fs.PrintDefaults()
		return err
	}
	if err != nil {
		return usageError{optionError(err)}
	}
	if fs.NArg() > 0 {
		return usagef("argument inattendu %q", fs.Arg(0))
	}
	if a.style, a.restore, err = console.New(a.out, *color); err != nil {
		return usageError{err}
	}
	return nil
}

// prober builds the TCP prober. When a listener is expected, it gets the
// whole -timeout to identify itself: on a loaded machine the default wait
// would miss it, and the zone would lose its strict mode for no reason.
// Otherwise the short default applies, since most services never speak first.
func prober(timeout time.Duration, secret, token string, trustBanner, expectListener bool) probe.TCPProber {
	p := probe.TCPProber{Timeout: timeout, Secret: secret, ExpectToken: token, TrustBanner: trustBanner}
	if expectListener {
		p.BannerTimeout = max(timeout, probe.DefaultBannerTimeout)
	}
	return p
}

// needProof refuses a strict measurement that nothing could back.
func needProof(secret string, trustBanner bool) error {
	if secret == "" && !trustBanner {
		return usagef("il faut un secret pour reconnaître les écouteurs (-secret-file ou %s).\n"+
			"-trust-banner accepte l'ancienne bannière, qu'une machine de la zone peut imiter", secretEnv)
	}
	return nil
}

// optionError words the errors of the flag package in the language of the tool.
func optionError(err error) error {
	text := err.Error()
	if name, ok := strings.CutPrefix(text, "flag provided but not defined: "); ok {
		return fmt.Errorf("option inconnue %s", name)
	}
	if name, ok := strings.CutPrefix(text, "flag needs an argument: "); ok {
		return fmt.Errorf("l'option %s attend une valeur", name)
	}
	if rest, ok := strings.CutPrefix(text, "invalid value "); ok {
		value, name, _ := strings.Cut(rest, " for flag ")
		name, _, _ = strings.Cut(name, ":")
		return fmt.Errorf("valeur %s invalide pour %s", value, name)
	}
	return err
}

// checkProbing validates the options shared by the commands that probe.
func checkProbing(from string, timeout time.Duration, parallel int) error {
	if from == "" {
		return usagef("-from est obligatoire")
	}
	if timeout <= 0 {
		return usagef("-timeout doit être positif, %s reçu", timeout)
	}
	if parallel < 1 || parallel > pool.MaxWorkers {
		return usagef("-parallel doit être compris entre 1 et %d, %d reçu", pool.MaxWorkers, parallel)
	}
	return nil
}

// checkLocality refuse de mesurer depuis une machine mal placée, sauf
// contournement explicite. C'est la garde contre le pire cas, un rapport faux
// mais crédible, produit quand la sonde ne traverse pas le pare-feu parce
// qu'elle part d'une machine qui n'est pas dans la zone déclarée, ou qui a une
// patte dans plusieurs zones à la fois.
func (a *app) checkLocality(m *matrix.Matrix, from string, skip bool) error {
	if skip {
		fmt.Fprintln(a.errOut, "Avertissement : contrôle de localité désactivé (-no-locality-check)")
		return nil
	}
	zones := make([]locality.Zone, 0, len(m.Zones))
	for _, z := range m.Zones {
		for _, side := range z.Segments() {
			zones = append(zones, locality.Zone{Name: z.Name, CIDR: side.CIDR})
		}
	}
	_, err := locality.Check(from, zones)
	return err
}

// localityLabel records in the report whether the placement of the machine
// was checked, so a forced measurement cannot be read as a regular one.
func localityLabel(skipped bool) string {
	if skipped {
		return "disabled"
	}
	return "passed"
}

func (a *app) validate(args []string) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	path := fs.String("matrix", "configs/matrix.yaml", "chemin de la matrice de flux")
	if err := a.parse(fs, args); err != nil {
		return err
	}

	m, err := matrix.Load(*path)
	if err != nil {
		return err
	}
	fallback := "interdit"
	if m.Default == matrix.ActionAllow {
		fallback = "autorisé"
	}
	fmt.Fprintf(a.out, "Matrice valide, %s, %s, tout le reste %s\n",
		console.Count(len(m.Zones), "zone", "zones"),
		console.Count(len(m.Flows), "flux déclaré", "flux déclarés"), fallback)
	return nil
}

func (a *app) plan(args []string) error {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	path := fs.String("matrix", "configs/matrix.yaml", "chemin de la matrice de flux")
	from := fs.String("from", "", "zone depuis laquelle les sondes partent")
	if err := a.parse(fs, args); err != nil {
		return err
	}
	if *from == "" {
		return usagef("-from est obligatoire")
	}

	m, err := matrix.Load(*path)
	if err != nil {
		return err
	}
	cases, err := m.Cases(*from)
	if err != nil {
		return err
	}

	a.showPlan(cases, *from)
	return nil
}

func (a *app) preflight(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("preflight", flag.ContinueOnError)
	path := fs.String("matrix", "configs/matrix.yaml", "chemin de la matrice de flux")
	from := fs.String("from", "", "zone depuis laquelle les sondes partent")
	proof := addProofFlags(fs)
	trustBanner := fs.Bool("trust-banner", false, "accepter l'ancienne bannière, sans preuve")
	timeout := fs.Duration("timeout", 2*time.Second, "délai par sonde")
	noLocalityCheck := fs.Bool("no-locality-check", false, "ne pas vérifier que la machine est dans la zone source")
	if err := a.parse(fs, args); err != nil {
		return exitUsage, err
	}
	if err := checkProbing(*from, *timeout, 1); err != nil {
		return exitUsage, err
	}
	secret, err := proof.load()
	if err != nil {
		return exitRuntime, err
	}
	if err := needProof(secret, *trustBanner); err != nil {
		return exitUsage, err
	}

	m, err := matrix.Load(*path)
	if err != nil {
		return exitRuntime, err
	}
	if err := a.checkLocality(m, *from, *noLocalityCheck); err != nil {
		return exitRuntime, err
	}

	runner := &verify.Runner{
		Matrix:  m,
		Prober:  prober(*timeout, secret, *proof.token, *trustBanner, true),
		Version: version,
		Options: verify.Options{From: *from},
	}

	statuses, err := runner.Preflight(ctx)
	if err != nil {
		return exitRuntime, err
	}

	if a.showPreflight(statuses, *from, secret != "") > 0 {
		return exitNonCompliant, nil
	}
	return exitOK, nil
}

func (a *app) discover(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("discover", flag.ContinueOnError)
	path := fs.String("matrix", "configs/matrix.yaml", "chemin de la matrice de flux")
	from := fs.String("from", "", "zone depuis laquelle les sondes partent")
	to := fs.String("to", "", "limiter la découverte à cette zone cible")
	portSpec := fs.String("ports", "", "ports et plages, ex 22,8000-8100. vide pour la liste étendue par défaut")
	out := fs.String("out", "", "écrire le rapport JSON dans ce fichier")
	timeout := fs.Duration("timeout", time.Second, "délai par sonde")
	parallel := fs.Int("parallel", 64, "nombre de sondes simultanées")
	proof := addProofFlags(fs)
	noLocalityCheck := fs.Bool("no-locality-check", false, "ne pas vérifier que la machine est dans la zone source")
	if err := a.parse(fs, args); err != nil {
		return exitUsage, err
	}
	if err := checkProbing(*from, *timeout, *parallel); err != nil {
		return exitUsage, err
	}
	secret, err := proof.load()
	if err != nil {
		return exitRuntime, err
	}

	ports, err := discover.ParsePortSpec(*portSpec)
	if err != nil {
		return exitUsage, usageError{err}
	}

	m, err := matrix.Load(*path)
	if err != nil {
		return exitRuntime, err
	}
	if err := a.checkLocality(m, *from, *noLocalityCheck); err != nil {
		return exitRuntime, err
	}

	swept, targets := len(ports), len(m.Targets(*from, *to))
	if swept == 0 {
		swept = len(discover.DefaultPorts)
	}
	progress := console.StartProgress(a.errOut, swept*targets, "ports")
	runner := &discover.Runner{
		Matrix:  m,
		Prober:  counted{prober(*timeout, secret, *proof.token, *proof.token != "", false), progress},
		Version: version,
		Options: discover.Options{
			From:     *from,
			To:       *to,
			Ports:    ports,
			Parallel: *parallel,
		},
	}

	services, err := runner.Run(ctx)
	progress.End()
	if err != nil {
		return exitRuntime, err
	}

	// Written before any display: an empty result is a result, and an older
	// report left in place would pass for the current one.
	report := discover.Report(services, *from, version)
	report.Run.Context["locality_check"] = localityLabel(*noLocalityCheck)
	report.Run.Context["probe_errors"] = strconv.Itoa(runner.Failed)
	if *out != "" {
		if err := report.WriteFile(*out); err != nil {
			return exitRuntime, err
		}
	}
	if runner.Failed > 0 {
		fmt.Fprintf(a.errOut, "Avertissement : %s, ces ports n'ont pas été mesurés\n",
			console.Count(runner.Failed, "sonde en erreur", "sondes en erreur"))
	}

	a.showDiscover(services, *from, swept, report, *out)
	if len(discover.Undeclared(services)) > 0 {
		return exitNonCompliant, nil
	}
	return exitOK, nil
}

func (a *app) verify(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	path := fs.String("matrix", "configs/matrix.yaml", "chemin de la matrice de flux")
	from := fs.String("from", "", "zone depuis laquelle les sondes partent")
	out := fs.String("out", "", "écrire le rapport JSON dans ce fichier")
	timeout := fs.Duration("timeout", 2*time.Second, "délai par sonde")
	parallel := fs.Int("parallel", 16, "nombre de sondes simultanées")
	listener := fs.Bool("listener", false, "demander des verdicts stricts, validés zone par zone")
	proof := addProofFlags(fs)
	trustBanner := fs.Bool("trust-banner", false, "accepter l'ancienne bannière, sans preuve")
	brief := fs.Bool("brief", false, "sortie d'une ligne, pour cron et supervision")
	noLocalityCheck := fs.Bool("no-locality-check", false, "ne pas vérifier que la machine est dans la zone source")
	if err := a.parse(fs, args); err != nil {
		return exitUsage, err
	}
	if err := checkProbing(*from, *timeout, *parallel); err != nil {
		return exitUsage, err
	}
	secret, err := proof.load()
	if err != nil {
		return exitRuntime, err
	}
	if *listener {
		if err := needProof(secret, *trustBanner); err != nil {
			return exitUsage, err
		}
	}

	m, err := matrix.Load(*path)
	if err != nil {
		return exitRuntime, err
	}
	if err := a.checkLocality(m, *from, *noLocalityCheck); err != nil {
		return exitRuntime, err
	}

	cases, err := m.Cases(*from)
	if err != nil {
		return exitRuntime, err
	}
	progress := console.StartProgress(a.errOut, len(cases), "passages")
	runner := &verify.Runner{
		Matrix:  m,
		Prober:  counted{prober(*timeout, secret, *proof.token, *trustBanner, *listener), progress},
		Version: version,
		Options: verify.Options{
			From:              *from,
			Parallel:          *parallel,
			ListenerRequested: *listener,
		},
	}

	report, err := runner.Run(ctx)
	progress.End()
	if err != nil {
		return exitRuntime, err
	}

	report.Run.Context["locality_check"] = localityLabel(*noLocalityCheck)
	if *listener {
		report.Run.Context["listener_proof"] = "challenge"
		if secret == "" {
			report.Run.Context["listener_proof"] = "banner"
		}
	}

	if *out != "" {
		if err := report.WriteFile(*out); err != nil {
			return exitRuntime, err
		}
	}

	counts := report.Counts()
	if *brief {
		fmt.Fprintf(a.out, "warden %s zone=%s strict=%s fail=%d review=%d pass=%d skipped=%d error=%d\n",
			version, *from, strings.Join(verify.StrictZones(report), "|"),
			counts[finding.StatusFail], counts[finding.StatusReview],
			counts[finding.StatusPass], counts[finding.StatusSkipped],
			counts[finding.StatusError])
	} else {
		a.showVerify(report, *from, *listener, *out)
	}

	if counts[finding.StatusFail] > 0 {
		return exitNonCompliant, nil
	}
	if !verify.Conclusive(report) {
		return exitRuntime, fmt.Errorf("aucune sonde n'a abouti, la conformité n'a pas pu être jugée")
	}
	return exitOK, nil
}

func (a *app) listen(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("listen", flag.ContinueOnError)
	addr := fs.String("addr", "0.0.0.0", "adresses d'écoute, 0.0.0.0,:: pour les deux familles")
	raw := fs.String("ports", "", "ports TCP séparés par des virgules, vide pour les ports de balayage par défaut")
	proof := addProofFlags(fs)
	duration := fs.Duration("duration", 0, "arrêt automatique après ce délai, 0 pour rester jusqu'à Ctrl+C")
	if err := a.parse(fs, args); err != nil {
		return err
	}

	if *duration < 0 {
		return usagef("-duration doit être positif, %s reçu", *duration)
	}
	ports, err := parsePorts(*raw)
	if err != nil {
		return usageError{err}
	}

	secret, err := proof.load()
	if err != nil {
		return err
	}
	addrs := strings.Split(strings.ReplaceAll(*addr, " ", ""), ",")
	cfg := listen.Config{Addrs: addrs, Ports: ports, Secret: secret, Token: *proof.token, Version: version}
	if secret == "" && cfg.Token == "" {
		if cfg.Token, err = listen.NewToken(); err != nil {
			return err
		}
	}

	limit := "jusqu'à Ctrl+C"
	if *duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *duration)
		defer cancel()
		limit = "arrêt automatique dans " + duration.String()
	}

	fmt.Fprintf(a.out, "%s sur %s, %s\n", a.style.Bold("Écoute"), console.Count(len(ports), "port", "ports"), limit)
	if secret == "" {
		fmt.Fprintf(a.errOut, "Avertissement : sans secret, une machine de la zone peut imiter cet écouteur\n")
		fmt.Fprintf(a.out, "Jeton %s\n", cfg.Token)
	}
	fmt.Fprintln(a.out)

	// Every port logs from its own goroutine.
	var mu sync.Mutex
	return listen.Serve(ctx, cfg, func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintf(a.out, "%s %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
	})
}

func parsePorts(raw string) ([]int, error) {
	if strings.TrimSpace(raw) == "" {
		return matrix.DefaultSweepPorts, nil
	}
	seen := make(map[int]bool)
	var ports []int
	for _, field := range strings.Split(raw, ",") {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		p, err := strconv.Atoi(field)
		if err != nil {
			return nil, fmt.Errorf("port invalide %q", field)
		}
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("port hors plage, %d", p)
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		ports = append(ports, p)
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("aucun port valide fourni")
	}
	if len(ports) > listen.MaxPorts {
		return nil, fmt.Errorf("%d ports demandés, maximum %d par écouteur", len(ports), listen.MaxPorts)
	}
	sort.Ints(ports)
	return ports, nil
}
