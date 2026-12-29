// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package main

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/terrypsv/Warden/internal/console"
	"github.com/terrypsv/Warden/internal/discover"
	"github.com/terrypsv/Warden/internal/finding"
	"github.com/terrypsv/Warden/internal/matrix"
	"github.com/terrypsv/Warden/internal/probe"
	"github.com/terrypsv/Warden/internal/verify"
)

// counted reports every probe to the progress line.
type counted struct {
	probe.Prober
	progress *console.Progress
}

func (c counted) Check(ctx context.Context, host, proto string, port int) probe.Result {
	defer c.progress.Step()
	return c.Prober.Check(ctx, host, proto, port)
}

var severityNames = map[finding.Severity]string{
	finding.SeverityCritical: "critique",
	finding.SeverityHigh:     "élevée",
	finding.SeverityMedium:   "moyenne",
	finding.SeverityLow:      "faible",
	finding.SeverityInfo:     "info",
}

// Display order, the worst first.
var (
	statusOrder = []finding.Status{
		finding.StatusFail, finding.StatusReview, finding.StatusError, finding.StatusSkipped,
	}
	severityOrder = []finding.Severity{
		finding.SeverityCritical, finding.SeverityHigh, finding.SeverityMedium, finding.SeverityLow, finding.SeverityInfo,
	}
)

// crossing is one flow finding, read back for display.
type crossing struct {
	finding.Finding
	to, service, proto string
	port               int
}

// frontier gathers the crossings towards one zone.
type frontier struct {
	zone                          string
	total                         int
	leaks, cuts, doubts, unjudged int
	gaps                          []crossing
	// silent counts the doubts due to silence alone, shown as one line.
	silent int
	reason string
	// stranded counts the probes that never left, for want of a route.
	stranded int
	route    string
}

func (f frontier) barrier() console.Barrier {
	switch {
	case f.leaks > 0:
		return console.Open
	case f.doubts+f.unjudged > 0:
		return console.Doubtful
	default:
		return console.Closed
	}
}

func readCrossing(f finding.Finding, from string) (crossing, bool) {
	rest, ok := strings.CutPrefix(f.Target.Identifier, from+"->")
	i := strings.LastIndex(rest, ":")
	if f.Target.Type != "flow" || !ok || i < 0 {
		return crossing{}, false
	}
	c := crossing{Finding: f, to: rest[:i], service: rest[i+1:]}
	proto, port, _ := strings.Cut(c.service, "/")
	c.proto = proto
	c.port, _ = strconv.Atoi(port) // icmp has none, zero is right
	return c, true
}

// liveness returns why the target of a silent flow is held to be up or not.
func liveness(f finding.Finding) string {
	for _, e := range f.Evidence {
		if e.Type == verify.LivenessEvidence {
			return e.Data
		}
	}
	return ""
}

// frontiers sorts the borders with the most serious first, then by name.
func frontiers(report *finding.Report, from string) []frontier {
	byZone := map[string]*frontier{}
	for _, f := range report.Findings {
		c, ok := readCrossing(f, from)
		if !ok {
			continue
		}
		b := byZone[c.to]
		if b == nil {
			b = &frontier{zone: c.to}
			byZone[c.to] = b
		}
		b.total++
		switch {
		case f.Status == finding.StatusFail && f.Expected == string(matrix.ActionDeny):
			b.leaks++
		case f.Status == finding.StatusFail:
			b.cuts++
		case f.Status == finding.StatusReview:
			b.doubts++
		case f.Status == finding.StatusError, f.Status == finding.StatusSkipped:
			b.unjudged++
		default:
			continue
		}
		if f.Status == finding.StatusReview && strings.HasPrefix(f.Observed, string(probe.OutcomeFiltered)) {
			b.silent++
			b.reason = liveness(f)
			continue
		}
		if _, detail, ok := strings.Cut(f.Observed, "("+probe.NoRoute); ok {
			b.stranded++
			b.route = probe.NoRoute + strings.TrimSuffix(detail, ")")
			continue
		}
		b.gaps = append(b.gaps, c)
	}
	out := make([]frontier, 0, len(byZone))
	for _, b := range byZone {
		slices.SortStableFunc(b.gaps, func(x, y crossing) int {
			return cmp.Or(
				cmp.Compare(slices.Index(statusOrder, x.Status), slices.Index(statusOrder, y.Status)),
				cmp.Compare(slices.Index(severityOrder, x.Severity), slices.Index(severityOrder, y.Severity)),
				strings.Compare(x.proto, y.proto),
				cmp.Compare(x.port, y.port))
		})
		out = append(out, *b)
	}
	slices.SortFunc(out, func(x, y frontier) int {
		return cmp.Or(
			cmp.Compare(y.leaks, x.leaks), cmp.Compare(y.cuts, x.cuts),
			cmp.Compare(y.doubts, x.doubts), strings.Compare(x.zone, y.zone))
	})
	return out
}

// tally words the gaps of a border or of a whole run.
func tally(leaks, cuts, doubts, unjudged int) string {
	var parts []string
	add := func(n int, one, many string) {
		if n > 0 {
			parts = append(parts, console.Count(n, one, many))
		}
	}
	add(leaks, "fuite", "fuites")
	add(cuts, "flux coupé", "flux coupés")
	add(doubts, "doute", "doutes")
	add(unjudged, "non jugé", "non jugés")
	if len(parts) == 0 {
		return "aucun écart"
	}
	return strings.Join(parts, ", ")
}

func (a *app) showVerify(report *finding.Report, from string, listenerRequested bool, out string) {
	s := a.style
	borders := frontiers(report, from)
	strict := map[string]bool{}
	for _, zone := range verify.StrictZones(report) {
		strict[zone] = true
	}

	attested := verify.AttestedZones(report)
	var leaks, cuts, doubts, unjudged, total, silent int
	for _, b := range borders {
		leaks, cuts, doubts, unjudged, total = leaks+b.leaks, cuts+b.cuts, doubts+b.doubts, unjudged+b.unjudged, total+b.total
		silent += b.silent
	}
	verdict := tally(leaks, cuts, doubts, unjudged)
	verdict = strings.ToUpper(verdict[:1]) + verdict[1:]
	switch {
	case leaks+cuts > 0:
		verdict = s.Alert(s.Bold(verdict))
	case doubts+unjudged > 0:
		verdict = s.Doubt(s.Bold(verdict))
	default:
		verdict = s.Bold(verdict)
	}
	fmt.Fprintf(a.out, "%s sur %s depuis %s\n", verdict,
		console.Count(total, "passage", "passages"), from)

	for _, b := range borders {
		summary := fmt.Sprintf("%s sur %d", tally(b.leaks, b.cuts, b.doubts, b.unjudged), b.total)
		if slices.Contains(attested, b.zone) {
			summary += ", cible attestée"
		}
		if listenerRequested {
			if strict[b.zone] {
				summary += ", écouteur " + map[bool]string{true: "annoncé sans preuve", false: "prouvé"}[report.Run.Context["listener_proof"] == "banner"]
			} else {
				summary += ", écouteur non prouvé"
			}
		}
		fmt.Fprintf(a.out, "\n%s   %s\n", s.Bold(s.Border(from, b.barrier(), b.zone)),
			s.Dim(summary))
		s.Table(a.out, "  ", a.gapRows(b.gaps))
		if b.stranded > 0 {
			fmt.Fprintf(a.out, "  %s, %s\n", s.Doubt(console.Count(b.stranded, "passage non mesuré", "passages non mesurés")), b.route)
		}
		if b.silent > 0 {
			fmt.Fprintf(a.out, "  %s, %s\n", s.Doubt(console.Count(b.silent, "passage silencieux", "passages silencieux")), b.reason)
		}
	}

	for _, f := range report.Findings {
		if f.Target.Type == "zone" && f.Severity != finding.SeverityInfo {
			fmt.Fprintf(a.out, "\n%s\n  sonde en %s, écouteur en %s\n", s.Doubt(f.Title), f.Expected, f.Observed)
		}
	}
	// One next step only, the one that settles the most.
	switch {
	case silent > 0:
		fmt.Fprintln(a.out, "\nSuite  vérifier que la cible est allumée, puis la déclarer (witness, attested)")
	case doubts > 0 && !listenerRequested:
		fmt.Fprintf(a.out, "\nSuite  lancer warden listen dans la zone cible, puis warden verify -listener\n")
	}
	a.footer(report, out)
}

func (a *app) gapRows(gaps []crossing) [][]console.Cell {
	s := a.style
	rows := make([][]console.Cell, 0, len(gaps))
	for _, c := range gaps {
		observed, detail, _ := strings.Cut(c.Observed, " (")
		detail = strings.TrimSuffix(detail, ")")
		bar, state, paint := console.Closed, "fermé", s.Alert
		switch probe.Outcome(observed) {
		case probe.OutcomeOpen:
			bar, state = console.Open, "ouvert"
		case probe.OutcomeRefused:
			bar, state, detail = console.Doubtful, "rejeté", "RST reçu"
		case probe.OutcomeFiltered:
			detail = "aucune réponse"
		case probe.OutcomeSkipped:
			bar, state, detail = console.Doubtful, "non mesuré", "agent récepteur nécessaire"
		default:
			bar, state = console.Doubtful, "en erreur"
		}
		if c.Status != finding.StatusFail {
			paint = s.Doubt
		}
		intent := "interdit"
		if c.Expected == string(matrix.ActionAllow) {
			intent = "autorisé"
		}
		rows = append(rows, []console.Cell{
			{Text: c.service}, {Text: s.Bar(bar), Paint: paint}, {Text: state, Paint: paint},
			{Text: intent}, {Text: severityNames[c.Severity]}, {Text: detail, Paint: s.Dim},
		})
	}
	return rows
}

// quoted shows a path between quotes, as it is typed: doubling the
// backslashes of a Windows path would make it impossible to copy.
func quoted(path string) string { return `"` + probe.Visible(path) + `"` }

func (a *app) footer(report *finding.Report, out string) {
	fmt.Fprintf(a.out, "\n%s\n", a.style.Dim(fmt.Sprintf("Warden %s, mesure %s du %s",
		version, report.Run.ID, report.Run.StartedAt.Local().Format("2006-01-02 à 15:04"))))
	if out != "" {
		fmt.Fprintf(a.out, "%s\n", a.style.Dim("Rapport "+quoted(out)))
	}
}

func (a *app) showPlan(cases []matrix.Case, from string) {
	s := a.style
	declared := 0
	byZone := map[string][]matrix.Case{}
	var zones []string
	for _, c := range cases {
		if c.Declared {
			declared++
		}
		if byZone[c.To.Name] == nil {
			zones = append(zones, c.To.Name)
		}
		byZone[c.To.Name] = append(byZone[c.To.Name], c)
	}
	slices.Sort(zones)
	fmt.Fprintf(a.out, "%s depuis %s, %s et %d par défaut\n",
		s.Bold(console.Count(len(cases), "passage à contrôler", "passages à contrôler")), from,
		console.Count(declared, "déclaré", "déclarés"), len(cases)-declared)

	for _, zone := range zones {
		list := byZone[zone]
		slices.SortStableFunc(list, func(x, y matrix.Case) int {
			return cmp.Or(strings.Compare(string(x.Proto), string(y.Proto)), cmp.Compare(x.Port, y.Port))
		})
		barrier := console.Closed
		rows := make([][]console.Cell, 0, len(list))
		for _, c := range list {
			bar, intent, origin := console.Closed, "interdit", "par défaut"
			if c.Expected == matrix.ActionAllow {
				bar, intent, barrier = console.Open, "autorisé", console.Open
			}
			if c.Declared {
				origin = "déclaré"
			}
			service := string(c.Proto)
			if c.Proto != matrix.ProtoICMP {
				service += "/" + strconv.Itoa(c.Port)
			}
			rows = append(rows, []console.Cell{
				{Text: service}, {Text: s.Bar(bar)}, {Text: intent}, {Text: origin, Paint: s.Dim},
			})
		}
		fmt.Fprintf(a.out, "\n%s   %s\n", s.Bold(s.Border(from, barrier, zone)), s.Dim(list[0].To.Probe))
		s.Table(a.out, "  ", rows)
	}
}

func (a *app) showPreflight(statuses []verify.ZoneStatus, from string, proven bool) (missing int) {
	s := a.style
	rows := make([][]console.Cell, 0, len(statuses))
	drift := false
	state := "écouteur annoncé"
	if proven {
		state = "écouteur prouvé"
	}
	for _, st := range statuses {
		row := []console.Cell{{Text: st.Zone}, {Text: state}, {Text: "tcp/" + strconv.Itoa(st.Port)}}
		switch {
		case !st.Confirmed:
			missing++
			row = []console.Cell{{Text: st.Zone}, {Text: "non prouvé", Paint: s.Doubt},
				{Text: console.Count(st.Tried, "port essayé", "ports essayés")}}
		case st.Version == "":
			row = append(row, console.Cell{Text: "version inconnue", Paint: s.Doubt})
		case st.Version != version:
			drift = true
			row = append(row, console.Cell{Text: "version " + st.Version, Paint: s.Doubt})
		default:
			row = append(row, console.Cell{Text: "version " + st.Version, Paint: s.Dim})
		}
		rows = append(rows, row)
	}
	ready := len(statuses) - missing
	verdict := fmt.Sprintf("%s sur %d", console.Count(ready, "zone prête", "zones prêtes"), len(statuses))
	if missing > 0 {
		verdict = s.Doubt(s.Bold(verdict))
	} else {
		verdict = s.Bold(verdict)
	}
	fmt.Fprintf(a.out, "%s pour le mode strict depuis %s\n\n", verdict, from)
	s.Table(a.out, "  ", rows)
	if drift {
		fmt.Fprintf(a.out, "\nLa sonde est en version %s. Installer la même version des deux côtés.\n", version)
	}
	if missing > 0 {
		fmt.Fprintln(a.out, "\nSans écouteur prouvé, la zone n'a pas de mode strict. C'est normal quand le\npare-feu bloque tous ses ports. Sinon, comparer le secret des deux côtés.")
	}
	return missing
}

func (a *app) showDiscover(services []discover.Service, from string, swept int, report *finding.Report, out string) {
	s := a.style
	undeclared := len(discover.Undeclared(services))
	ports := console.Count(swept, "port balayé", "ports balayés") + " par zone"
	if undeclared == 0 {
		fmt.Fprintf(a.out, "%s depuis %s, %s\n", s.Bold("Aucun service hors registre"), from, ports)
	} else {
		fmt.Fprintf(a.out, "%s depuis %s, %s\n",
			s.Doubt(s.Bold(console.Count(undeclared, "service hors registre", "services hors registre"))), from, ports)
	}

	for start := 0; start < len(services); {
		end := start
		for end < len(services) && services[end].Zone == services[start].Zone {
			end++
		}
		rows := make([][]console.Cell, 0, end-start)
		for _, svc := range services[start:end] {
			row := []console.Cell{{Text: "tcp/" + strconv.Itoa(svc.Port)}, {Text: s.Bar(console.Open)}}
			switch {
			case svc.ListenerConfirmed:
				row = append(row, console.Cell{Text: "écouteur Warden", Paint: s.Dim})
			case svc.Declared && svc.Action == matrix.ActionAllow:
				row = append(row, console.Cell{Text: "déclaré, autorisé"})
			case svc.Declared:
				row = append(row, console.Cell{Text: "déclaré, interdit", Paint: s.Alert})
			default:
				row = append(row, console.Cell{Text: "hors registre", Paint: s.Doubt}, console.Cell{Text: svc.Banner, Paint: s.Dim})
			}
			rows = append(rows, row)
		}
		fmt.Fprintf(a.out, "\n%s\n", s.Bold(s.Border(from, console.Open, services[start].Zone)))
		s.Table(a.out, "  ", rows)
		start = end
	}

	if fragment := discover.YAMLSuggestion(services, from); fragment != "" {
		fmt.Fprintf(a.out, "\nÀ relire puis à ajouter sous flows dans la matrice\n\n%s", fragment)
	}
	a.footer(report, out)
}

func usage(w io.Writer) {
	fmt.Fprint(w, `Warden vérifie que les zones d'un réseau sont cloisonnées comme déclaré.

  warden validate   contrôler la matrice
  warden plan       lister les passages qui seront sondés
  warden secret     créer le secret partagé avec les écouteurs
  warden listen     ouvrir des écouteurs dans une zone cible
  warden preflight  vérifier que les écouteurs répondent
  warden verify     mesurer et comparer à la matrice
  warden discover   chercher les services absents de la matrice

Exemples
  warden verify -matrix zones.yaml -from red -out rapport.json
  warden discover -matrix zones.yaml -from red -to dmz

Mesure stricte, avec un écouteur dans chaque zone cible
  warden secret -out campagne.key
  warden listen -secret-file campagne.key -duration 10m
  warden verify -matrix zones.yaml -from red -listener -secret-file campagne.key

Codes de sortie
  0 conforme, 1 usage, 2 erreur d'exécution, 3 écarts trouvés, 130 interrompu

Options d'une commande : warden verify -h
`)
}
