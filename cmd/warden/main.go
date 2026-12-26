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
	"text/tabwriter"
	"time"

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
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// A second Ctrl+C kills the process instead of waiting for the probes.
	context.AfterFunc(ctx, stop)
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, out, errOut io.Writer) int {
	a := app{out: out, errOut: errOut}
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
	case "listen":
		err = a.listen(ctx, rest)
	case "help", "-h", "--help":
		usage(out)
	default:
		fmt.Fprintf(errOut, "sous-commande inconnue: %q\nAide: warden help\n", name)
		return exitUsage
	}

	var misuse usageError
	switch {
	case err == nil:
		return code
	case errors.Is(err, flag.ErrHelp):
		return exitOK
	case errors.As(err, &misuse):
		fmt.Fprintf(errOut, "erreur: %v\nAide: warden %s -h\n", err, name)
		return exitUsage
	case errors.Is(err, context.Canceled):
		fmt.Fprintln(errOut, "mesure interrompue: aucun verdict rendu, aucun rapport ecrit")
		return exitInterrupted
	default:
		fmt.Fprintf(errOut, "erreur: %v\n", err)
		return exitRuntime
	}
}

// parse reads the options of one subcommand. A stray argument is refused:
// the flag package stops at the first one, so every option after it would be
// dropped in silence.
func (a app) parse(fs *flag.FlagSet, args []string) error {
	fs.SetOutput(io.Discard)
	err := fs.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintf(a.out, "Options de warden %s:\n", fs.Name())
		fs.SetOutput(a.out)
		fs.PrintDefaults()
		return err
	}
	if err != nil {
		return usageError{err}
	}
	if fs.NArg() > 0 {
		return usagef("argument inattendu: %q", fs.Arg(0))
	}
	return nil
}

// checkProbing validates the options shared by the commands that probe.
func checkProbing(from, token string, timeout time.Duration, parallel int) error {
	if from == "" {
		return usagef("-from est obligatoire")
	}
	if timeout <= 0 {
		return usagef("-timeout doit etre positif, %s recu", timeout)
	}
	if parallel < 1 || parallel > pool.MaxWorkers {
		return usagef("-parallel doit etre compris entre 1 et %d, %d recu", pool.MaxWorkers, parallel)
	}
	if token != "" {
		if err := probe.CheckToken(token); err != nil {
			return usageError{err}
		}
	}
	return nil
}

func usage(w io.Writer) {
	fmt.Fprint(w, `warden - validation active du cloisonnement reseau

Usage:
  warden validate  -matrix <fichier>
  warden plan      -matrix <fichier> -from <zone>
  warden preflight -matrix <fichier> -from <zone> [-token <jeton>]
  warden verify    -matrix <fichier> -from <zone> [-listener] [-token <jeton>] [-out rapport.json] [-brief]
  warden discover  -matrix <fichier> -from <zone> [-to <zone>] [-ports 22,8000-8100] [-out decouverte.json]
  warden listen    -ports 22,80,443 [-addr 0.0.0.0] [-token <jeton>] [-duration 10m]
  warden version

Mode strict:
  1. Dans chaque zone cible: warden listen -token <jeton> -duration 10m
  2. Depuis la zone source:  warden preflight ... -token <jeton>
  3. Si preflight est vert:  warden verify ... -listener -token <jeton>

  Le mode strict ne s'applique qu'aux zones ou un ecouteur a reellement
  repondu. Une zone non confirmee reste en blind et produit son constat.

Decouverte:
  verify controle ce qui est declare, discover trouve ce qui ne l'est pas.
  Tout service signale par discover est un trou dans la declaration, pas
  forcement dans le pare-feu.

Localite:
  verify, preflight et discover refusent de mesurer si la machine n'est pas
  dans la zone source, ou si elle a une patte dans plusieurs zones. Une telle
  machine contourne le pare-feu et produit un rapport faux mais credible.
  Forcer avec -no-locality-check si le contournement est voulu.

Codes de sortie:
  0 conforme    1 usage    2 erreur d'execution    3 non-conformites detectees
  130 mesure interrompue, aucun verdict rendu
`)
}

// checkLocality refuse de mesurer depuis une machine mal placee, sauf
// contournement explicite. C'est la garde contre le pire cas: un rapport faux
// mais credible, produit quand la sonde ne traverse pas le pare-feu parce
// qu'elle part d'une machine qui n'est pas dans la zone declaree, ou qui a une
// patte dans plusieurs zones a la fois.
func (a app) checkLocality(m *matrix.Matrix, from string, skip bool) error {
	if skip {
		fmt.Fprintln(a.errOut, "avertissement: verification de localite desactivee (-no-locality-check)")
		return nil
	}
	zones := make([]locality.Zone, 0, len(m.Zones))
	for _, z := range m.Zones {
		zones = append(zones, locality.Zone{Name: z.Name, CIDR: z.CIDR})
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

func (a app) validate(args []string) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	path := fs.String("matrix", "configs/matrix.yaml", "chemin de la matrice de flux")
	if err := a.parse(fs, args); err != nil {
		return err
	}

	m, err := matrix.Load(*path)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out, "matrice valide: %d zone(s), %d flux declare(s), defaut %s\n",
		len(m.Zones), len(m.Flows), m.Default)
	return nil
}

func (a app) plan(args []string) error {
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

	tw := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "FLUX\tCIBLE\tATTENDU\tSOURCE")
	declared := 0
	for _, c := range cases {
		origin := "defaut"
		if c.Declared {
			origin = "declare"
			declared++
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", c.Key, c.To.Probe, c.Expected, origin)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(a.out, "\n%d controle(s): %d declare(s), %d issu(s) de l'action par defaut\n",
		len(cases), declared, len(cases)-declared)
	return nil
}

func (a app) preflight(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("preflight", flag.ContinueOnError)
	path := fs.String("matrix", "configs/matrix.yaml", "chemin de la matrice de flux")
	from := fs.String("from", "", "zone depuis laquelle les sondes partent")
	token := fs.String("token", "", "jeton attendu des ecouteurs")
	timeout := fs.Duration("timeout", 2*time.Second, "delai par sonde")
	noLocalityCheck := fs.Bool("no-locality-check", false, "ne pas verifier que la machine est dans la zone source")
	if err := a.parse(fs, args); err != nil {
		return exitUsage, err
	}
	if err := checkProbing(*from, *token, *timeout, 1); err != nil {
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
		Prober:  probe.TCPProber{Timeout: *timeout, ExpectToken: *token},
		Version: version,
		Options: verify.Options{From: *from},
	}

	statuses, err := runner.Preflight(ctx)
	if err != nil {
		return exitRuntime, err
	}

	tw := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ZONE\tECOUTEUR\tPORT\tVERSION\tPORTS TESTES")
	missing := 0
	for _, st := range statuses {
		state := "absent"
		port := "-"
		listenerVersion := "-"
		if st.Confirmed {
			state = "confirme"
			port = strconv.Itoa(st.Port)
			listenerVersion = st.Version
			if listenerVersion == "" {
				listenerVersion = "inconnue"
			}
		} else {
			missing++
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\n", st.Zone, state, port, listenerVersion, st.Tried)
	}
	if err := tw.Flush(); err != nil {
		return exitRuntime, err
	}
	fmt.Fprintln(a.out)

	for _, st := range statuses {
		if st.Confirmed && st.Version != "" && st.Version != version {
			fmt.Fprintf(a.out, "attention: zone %s en version %s, sonde en version %s\n", st.Zone, st.Version, version)
		}
	}

	if missing > 0 {
		fmt.Fprintf(a.out, "%d zone(s) sans ecouteur confirme. Les verdicts y seront blind.\n", missing)
		fmt.Fprintln(a.out, "note: une zone entierement bloquee ne peut pas etre confirmee, c'est attendu.")
		return exitNonCompliant, nil
	}
	fmt.Fprintln(a.out, "toutes les zones cibles sont pretes pour une mesure en mode strict")
	return exitOK, nil
}

func (a app) discover(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("discover", flag.ContinueOnError)
	path := fs.String("matrix", "configs/matrix.yaml", "chemin de la matrice de flux")
	from := fs.String("from", "", "zone depuis laquelle les sondes partent")
	to := fs.String("to", "", "limiter la decouverte a cette zone cible")
	portSpec := fs.String("ports", "", "ports et plages, ex 22,8000-8100. Vide = liste etendue par defaut")
	out := fs.String("out", "", "ecrire le rapport JSON dans ce fichier")
	timeout := fs.Duration("timeout", time.Second, "delai par sonde")
	parallel := fs.Int("parallel", 64, "nombre de sondes simultanees")
	token := fs.String("token", "", "jeton des ecouteurs warden, pour ne pas les confondre avec des services")
	noLocalityCheck := fs.Bool("no-locality-check", false, "ne pas verifier que la machine est dans la zone source")
	if err := a.parse(fs, args); err != nil {
		return exitUsage, err
	}
	if err := checkProbing(*from, *token, *timeout, *parallel); err != nil {
		return exitUsage, err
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

	runner := &discover.Runner{
		Matrix:  m,
		Prober:  probe.TCPProber{Timeout: *timeout, ExpectToken: *token},
		Version: version,
		Options: discover.Options{
			From:     *from,
			To:       *to,
			Ports:    ports,
			Parallel: *parallel,
		},
	}

	services, err := runner.Run(ctx)
	if err != nil {
		return exitRuntime, err
	}

	// Written before any display: an empty result is a result, and an older
	// report left in place would pass for the current one.
	if *out != "" {
		report := discover.Report(services, *from, version)
		report.Run.Context["locality_check"] = localityLabel(*noLocalityCheck)
		report.Run.Context["probe_errors"] = strconv.Itoa(runner.Failed)
		if err := report.WriteFile(*out); err != nil {
			return exitRuntime, err
		}
	}
	if runner.Failed > 0 {
		fmt.Fprintf(a.errOut, "avertissement: %d sonde(s) en erreur, ces ports n'ont pas ete mesures\n", runner.Failed)
	}

	swept := len(ports)
	if swept == 0 {
		swept = len(discover.DefaultPorts)
	}
	fmt.Fprintf(a.out, "warden %s - decouverte depuis %s, %d port(s) balaye(s) par zone\n\n", version, *from, swept)

	if len(services) == 0 {
		fmt.Fprintln(a.out, "aucun service joignable")
		if *out != "" {
			fmt.Fprintf(a.out, "rapport JSON: %s\n", *out)
		}
		return exitOK, nil
	}

	tw := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ZONE\tPORT\tETAT\tDETAIL")
	for _, s := range services {
		state := "non declare"
		detail := "-"
		switch {
		case s.ListenerConfirmed:
			state = "ecouteur warden"
			detail = "ignore"
		case s.Declared:
			state = "declare"
			detail = string(s.Action)
		case s.Banner != "":
			detail = s.Banner
		}
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\n", s.Zone, s.Port, state, detail)
	}
	if err := tw.Flush(); err != nil {
		return exitRuntime, err
	}

	undeclared := discover.Undeclared(services)
	fmt.Fprintf(a.out, "\n%d service(s) joignable(s), dont %d absent(s) de la matrice\n",
		len(services), len(undeclared))

	if *out != "" {
		fmt.Fprintf(a.out, "rapport JSON: %s\n", *out)
	}

	if fragment := discover.YAMLSuggestion(services, *from); fragment != "" {
		fmt.Fprintf(a.out, "\nA integrer dans la matrice apres relecture:\n\n%s", fragment)
		return exitNonCompliant, nil
	}
	return exitOK, nil
}

func (a app) verify(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	path := fs.String("matrix", "configs/matrix.yaml", "chemin de la matrice de flux")
	from := fs.String("from", "", "zone depuis laquelle les sondes partent")
	out := fs.String("out", "", "ecrire le rapport JSON dans ce fichier")
	timeout := fs.Duration("timeout", 2*time.Second, "delai par sonde")
	parallel := fs.Int("parallel", 16, "nombre de sondes simultanees")
	listener := fs.Bool("listener", false, "demander des verdicts stricts, valides zone par zone")
	token := fs.String("token", "", "jeton attendu des ecouteurs, vide accepte toute banniere warden")
	brief := fs.Bool("brief", false, "sortie d'une ligne, pour cron et supervision")
	noLocalityCheck := fs.Bool("no-locality-check", false, "ne pas verifier que la machine est dans la zone source")
	if err := a.parse(fs, args); err != nil {
		return exitUsage, err
	}
	if err := checkProbing(*from, *token, *timeout, *parallel); err != nil {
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
		Matrix: m,
		Prober: probe.TCPProber{
			Timeout:     *timeout,
			ExpectToken: *token,
		},
		Version: version,
		Options: verify.Options{
			From:              *from,
			Parallel:          *parallel,
			ListenerRequested: *listener,
		},
	}

	report, err := runner.Run(ctx)
	if err != nil {
		return exitRuntime, err
	}

	report.Run.Context["locality_check"] = localityLabel(*noLocalityCheck)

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
		a.printSummary(report, counts, *listener, *out)
	}

	if counts[finding.StatusFail] > 0 {
		return exitNonCompliant, nil
	}
	if !verify.Conclusive(report) {
		return exitRuntime, fmt.Errorf("aucune sonde n'a abouti, la conformite n'a pas pu etre jugee")
	}
	return exitOK, nil
}

func (a app) printSummary(report *finding.Report, counts map[finding.Status]int, listenerRequested bool, out string) {
	strictZones := verify.StrictZones(report)

	mode := "blind"
	if listenerRequested {
		if len(strictZones) == 0 {
			mode = "strict demande, aucune zone confirmee"
		} else {
			mode = "strict confirme sur " + strings.Join(strictZones, ", ")
		}
	}

	fmt.Fprintf(a.out, "warden %s - run %s - mode %s\n", version, report.Run.ID, mode)
	fmt.Fprintf(a.out, "%d controle(s): %d fail, %d review, %d pass, %d skipped, %d error\n\n",
		len(report.Findings),
		counts[finding.StatusFail], counts[finding.StatusReview],
		counts[finding.StatusPass], counts[finding.StatusSkipped],
		counts[finding.StatusError])

	tw := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
	shown := 0
	for _, f := range report.Findings {
		if f.Status != finding.StatusFail && f.Status != finding.StatusReview {
			continue
		}
		if shown == 0 {
			fmt.Fprintln(tw, "STATUT\tGRAVITE\tCIBLE\tATTENDU\tOBSERVE")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			f.Status, f.Severity, f.Target.Identifier, f.Expected, shortOutcome(f.Observed))
		shown++
	}
	if shown > 0 {
		_ = tw.Flush()
		fmt.Fprintln(a.out)
	} else if verify.Conclusive(report) {
		fmt.Fprintln(a.out, "aucun ecart entre la matrice et le reseau observe")
	}
	if n := counts[finding.StatusError]; n > 0 {
		fmt.Fprintf(a.out, "attention: %d controle(s) en erreur, non juges\n", n)
	}

	if listenerRequested && len(strictZones) == 0 {
		fmt.Fprintln(a.out, "note: -listener demande mais aucune banniere warden recue. Les verdicts restent blind.")
	}
	if !listenerRequested && counts[finding.StatusReview] > 0 {
		fmt.Fprintln(a.out, "note: mode blind, les RST sont ambigus. Lancer warden listen dans les zones cibles puis relancer avec -listener.")
	}
	if out != "" {
		fmt.Fprintf(a.out, "rapport JSON: %s\n", out)
	}
}

func shortOutcome(s string) string {
	if i := strings.Index(s, " ("); i > 0 && !strings.HasPrefix(s, "open (") {
		return s[:i]
	}
	return s
}

func (a app) listen(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("listen", flag.ContinueOnError)
	addr := fs.String("addr", "0.0.0.0", "adresse d'ecoute")
	raw := fs.String("ports", "", "ports TCP separes par des virgules, vide = ports de balayage par defaut")
	token := fs.String("token", "", "jeton a annoncer, genere aleatoirement si vide")
	duration := fs.Duration("duration", 0, "arret automatique apres ce delai, 0 pour rester jusqu'a Ctrl+C")
	if err := a.parse(fs, args); err != nil {
		return err
	}

	if *duration < 0 {
		return usagef("-duration doit etre positif, %s recu", *duration)
	}
	ports, err := parsePorts(*raw)
	if err != nil {
		return usageError{err}
	}

	value := *token
	if value == "" {
		value, err = listen.NewToken()
		if err != nil {
			return err
		}
	} else if err := probe.CheckToken(value); err != nil {
		return usageError{err}
	}

	limit := "aucune, Ctrl+C pour arreter"
	if *duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *duration)
		defer cancel()
		limit = "arret automatique dans " + duration.String()
	}

	fmt.Fprintf(a.out, "warden %s - ecoute sur %d port(s), %s\n", version, len(ports), limit)
	fmt.Fprintf(a.out, "jeton: %s\n", value)
	fmt.Fprintf(a.out, "cote sonde: warden preflight ... -token %s\n\n", value)

	// Every port logs from its own goroutine.
	var mu sync.Mutex
	return listen.Serve(ctx, *addr, ports, value, version, func(format string, args ...any) {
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
			return nil, fmt.Errorf("port hors plage: %d", p)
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
		return nil, fmt.Errorf("%d ports demandes, maximum %d par ecouteur", len(ports), listen.MaxPorts)
	}
	sort.Ints(ports)
	return ports, nil
}
