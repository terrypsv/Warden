// Copyright (c) 2026 Terry Passave. All rights reserved.
// Proprietary and confidential. Unauthorized use is prohibited.

// Package verify runs the expanded matrix against the network and turns raw
// probe outcomes into findings.
package verify

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/terrypsv/Warden/internal/finding"
	"github.com/terrypsv/Warden/internal/matrix"
	"github.com/terrypsv/Warden/internal/pool"
	"github.com/terrypsv/Warden/internal/probe"
)

// defaultParallel applies when the caller does not choose.
const defaultParallel = 16

// LivenessEvidence is the evidence type that tells why the target of a silent
// flow is held to be up, or is not.
const LivenessEvidence = "liveness"

// Category is the finding category emitted by this package.
const Category = "network-segmentation"

// sensitivePorts escalate a leak from high to critical. Reaching remote
// administration or file sharing across a boundary that should be closed is
// not the same class of problem as reaching a web port.
var sensitivePorts = map[int]bool{
	22: true, 135: true, 139: true, 445: true, 1433: true,
	3306: true, 3389: true, 5432: true, 5985: true, 5986: true,
}

// Options configures a run.
type Options struct {
	// From is the zone Warden is running in.
	From string
	// Parallel caps concurrent probes.
	Parallel int
	// ListenerRequested asks for strict verdicts, where a refusal can only
	// come from the firewall because a listener answers on every port. The
	// request alone is not enough: strict applies per zone, and only where a
	// listener actually proved itself by returning a valid banner. An
	// operator who forgets to start a listener in one zone gets honest
	// review verdicts there instead of undeserved passes.
	ListenerRequested bool
}

// Runner executes a verification pass.
type Runner struct {
	Matrix  *matrix.Matrix
	Prober  probe.Prober
	Options Options
	Version string
}

// ZoneStatus is the readiness of one target zone, as seen from the source.
type ZoneStatus struct {
	Zone string
	// Confirmed is true when a listener answered with a valid banner.
	Confirmed bool
	// Port is the port that answered, zero when none did.
	Port int
	// Version is the build the listener announced, empty when unknown.
	Version string
	// Tried counts the ports probed before giving up.
	Tried int
}

// Preflight checks whether a listener is reachable in every target zone,
// before any compliance verdict is computed. It exists because the strict
// workflow spans several machines: an operator who starts the listener in the
// wrong zone, on ports already taken, or stops it too early, otherwise only
// finds out after a full run whose verdicts are quietly degraded.
//
// Preflight stops probing a zone as soon as one banner comes back, so it is
// cheap enough to run before every measurement.
func (r *Runner) Preflight(ctx context.Context) ([]ZoneStatus, error) {
	if r.Matrix == nil {
		return nil, fmt.Errorf("no matrix loaded")
	}
	if r.Prober == nil {
		return nil, fmt.Errorf("no prober configured")
	}
	cases, err := r.Matrix.Cases(r.Options.From)
	if err != nil {
		return nil, err
	}

	byZone := make(map[string][]matrix.Case)
	var order []string
	for _, c := range cases {
		if c.Proto != matrix.ProtoTCP {
			continue
		}
		if _, seen := byZone[c.To.Name]; !seen {
			order = append(order, c.To.Name)
		}
		byZone[c.To.Name] = append(byZone[c.To.Name], c)
	}
	sort.Strings(order)

	statuses := make([]ZoneStatus, len(order))
	err = pool.Run(ctx, len(order), defaultParallel, func(i int) {
		st := ZoneStatus{Zone: order[i]}
		for _, c := range byZone[order[i]] {
			if ctx.Err() != nil {
				break
			}
			st.Tried++
			res := r.Prober.Check(ctx, c.To.Probe, string(c.Proto), c.Port)
			if res.ListenerConfirmed {
				st.Confirmed = true
				st.Port = c.Port
				st.Version = res.ListenerVersion
				break
			}
		}
		statuses[i] = st
	})
	if err != nil {
		return nil, err
	}
	return statuses, nil
}

// Run probes every case and returns the report. A failing check is data, not
// an error. The error return covers setup failures and interruption: a partial
// measurement yields no report at all, since the missing checks would read as
// something the network did.
func (r *Runner) Run(ctx context.Context) (*finding.Report, error) {
	if r.Matrix == nil {
		return nil, fmt.Errorf("no matrix loaded")
	}
	if r.Prober == nil {
		return nil, fmt.Errorf("no prober configured")
	}
	cases, err := r.Matrix.Cases(r.Options.From)
	if err != nil {
		return nil, err
	}

	version := r.Version
	if version == "" {
		version = "dev"
	}
	report := finding.NewReport("warden", version)
	report.Run.Context["source_zone"] = r.Options.From
	report.Run.Context["default_action"] = string(r.Matrix.Default)
	report.Run.Context["cases"] = strconv.Itoa(len(cases))
	report.Run.Context["listener_requested"] = strconv.FormatBool(r.Options.ListenerRequested)

	parallel := r.Options.Parallel
	if parallel <= 0 {
		parallel = defaultParallel
	}

	zones := targetZones(cases)
	witnesses := make(map[string]int, len(zones))
	for _, z := range zones {
		witnesses[z.Name] = r.witnessPort(z)
	}
	before, err := r.checkPorts(ctx, zones, witnesses)
	if err != nil {
		return nil, err
	}

	results := make([]probe.Result, len(cases))
	err = pool.Run(ctx, len(cases), parallel, func(i int) {
		c := cases[i]
		results[i] = r.Prober.Check(ctx, c.To.Probe, string(c.Proto), c.Port)
	})
	if err != nil {
		return nil, err
	}

	alive, err := r.signsOfLife(ctx, zones, witnesses, before, cases, results)
	if err != nil {
		return nil, err
	}

	// A listener proves itself by answering with a valid banner on at least
	// one port of a zone. Absent that proof, strict does not apply there.
	strictZones := make(map[string]bool)
	zoneVersions := make(map[string]map[string]bool)
	for i, c := range cases {
		if !results[i].ListenerConfirmed {
			continue
		}
		strictZones[c.To.Name] = true
		if zoneVersions[c.To.Name] == nil {
			zoneVersions[c.To.Name] = make(map[string]bool)
		}
		zoneVersions[c.To.Name][results[i].ListenerVersion] = true
	}

	seq := 0
	for i, c := range cases {
		seq++
		strict := r.Options.ListenerRequested && strictZones[c.To.Name]
		report.Add(r.finding(seq, c, results[i], strict, alive[c.To.Name]))
	}

	if r.Options.ListenerRequested {
		for _, name := range sortedZones(zones, func(string) bool { return true }) {
			if !strictZones[name] {
				seq++
				report.Add(r.unconfirmedListener(seq, name))
				continue
			}
			if mismatch := versionMismatch(zoneVersions[name], version); mismatch != "" {
				seq++
				report.Add(r.versionDrift(seq, name, mismatch, version))
			}
		}
	}

	report.Run.Context["proven_zones"] = strings.Join(sortedZones(zones, func(n string) bool {
		return alive[n].proven && !alive[n].attested
	}), ",")
	report.Run.Context["attested_zones"] = strings.Join(sortedZones(zones, func(n string) bool { return alive[n].attested }), ",")
	report.Run.Context["unproven_zones"] = strings.Join(sortedZones(zones, func(n string) bool { return !alive[n].proven }), ",")
	report.Run.Context["strict_zones"] = strings.Join(sortedTrue(strictZones), ",")
	report.Finish()
	return report, nil
}

// Conclusive reports whether at least one flow could be judged. When every
// probe broke, the absence of failure says nothing about the network.
func Conclusive(report *finding.Report) bool {
	broken := false
	for _, f := range report.Findings {
		if f.Target.Type != "flow" {
			continue
		}
		switch f.Status {
		case finding.StatusPass, finding.StatusFail, finding.StatusReview:
			return true
		case finding.StatusError:
			broken = true
		}
	}
	return !broken
}

// StrictZones reports which target zones proved a listener during a run.
func StrictZones(report *finding.Report) []string { return zoneList(report, "strict_zones") }

// AttestedZones reports the zones whose target is up on the word of the
// operator only.
func AttestedZones(report *finding.Report) []string { return zoneList(report, "attested_zones") }

func zoneList(report *finding.Report, key string) []string {
	raw := report.Run.Context[key]
	if raw == "" {
		return nil
	}
	return strings.Split(raw, ",")
}

func (r *Runner) unconfirmedListener(seq int, zone string) finding.Finding {
	return finding.Finding{
		ID:       fmt.Sprintf("WRD-SEG-%04d", seq),
		Title:    "Mode strict demandé mais aucun écouteur confirmé dans la zone " + zone,
		Category: Category,
		Severity: finding.SeverityInfo,
		Status:   finding.StatusReview,
		Target:   finding.Target{Type: "zone", Identifier: zone},
		Expected: "écouteur Warden prouvé sur au moins un port joignable",
		Observed: "aucun écouteur prouvé",
		Remediation: "Lancer warden listen dans cette zone avec le même secret que la sonde, ou accepter des verdicts blind. " +
			"Note : si tous les ports de la zone sont correctement bloqués, aucun écouteur ne peut " +
			"répondre et la confirmation est impossible par construction.",
		Declared: false,
	}
}

func (r *Runner) versionDrift(seq int, zone, observed, expected string) finding.Finding {
	return finding.Finding{
		ID:       fmt.Sprintf("WRD-SEG-%04d", seq),
		Title:    "Écart de version entre la sonde et l'écouteur de la zone " + zone,
		Category: Category,
		Severity: finding.SeverityLow,
		Status:   finding.StatusReview,
		Target:   finding.Target{Type: "zone", Identifier: zone},
		Expected: expected,
		Observed: observed,
		Remediation: "Redéployer le même binaire des deux côtés. Deux versions différentes " +
			"peuvent interpréter la matrice ou la bannière différemment, ce qui rend la mesure douteuse.",
		Declared: false,
	}
}

func (r *Runner) finding(seq int, c matrix.Case, res probe.Result, strict bool, alive life) finding.Finding {
	status, severity, title, remediation := r.verdict(c, res, strict, alive)

	observed := string(res.Outcome)
	switch {
	case res.Outcome == probe.OutcomeOpen && res.ListenerConfirmed:
		observed = "open (écouteur Warden)"
	case res.Outcome == probe.OutcomeOpen:
		observed = "open (service tiers)"
	case res.Detail != "":
		observed = fmt.Sprintf("%s (%s)", res.Outcome, res.Detail)
	}

	description := c.Comment
	if description == "" && !c.Declared {
		description = "Flux absent de la matrice, évalué avec l'action par défaut."
	}

	evidence := []finding.Evidence{{
		Type: "probe",
		Data: fmt.Sprintf("dst=%s proto=%s port=%d outcome=%s latency=%s mode=%s",
			c.To.Probe, c.Proto, c.Port, res.Outcome, res.Latency.Round(1e6), modeLabel(strict)),
	}}
	if res.Banner != "" {
		evidence = append(evidence, finding.Evidence{Type: "banner", Data: res.Banner})
	}

	if res.Outcome == probe.OutcomeFiltered {
		evidence = append(evidence, finding.Evidence{Type: LivenessEvidence, Data: alive.reason})
	}

	return finding.Finding{
		ID:          fmt.Sprintf("WRD-SEG-%04d", seq),
		Title:       title,
		Description: description,
		Category:    Category,
		Severity:    severity,
		Status:      status,
		Target:      finding.Target{Type: "flow", Identifier: c.Key},
		Expected:    string(c.Expected),
		Observed:    observed,
		Remediation: remediation,
		Declared:    c.Declared,
		Evidence:    evidence,
		References:  convert(c.References),
	}
}

func (r *Runner) verdict(c matrix.Case, res probe.Result, strict bool, alive life) (finding.Status, finding.Severity, string, string) {
	label := c.Key

	switch res.Outcome {
	case probe.OutcomeSkipped:
		return finding.StatusSkipped, finding.SeverityInfo,
			"Contrôle non exécuté : " + label, res.Detail
	case probe.OutcomeError:
		return finding.StatusError, finding.SeverityInfo,
			"Sonde en échec : " + label, "Vérifier la joignabilité de la sonde distante."
	}

	if c.Expected == matrix.ActionAllow {
		switch res.Outcome {
		case probe.OutcomeOpen:
			return finding.StatusPass, finding.SeverityInfo,
				"Flux autorisé et joignable : " + label, ""
		case probe.OutcomeFiltered:
			if !alive.proven {
				return finding.StatusFail, finding.SeverityMedium,
					"Flux déclaré autorisé mais sans réponse : " + label,
					"La cible n'a donné aucun signe de vie. Vérifier d'abord qu'elle est allumée, puis la règle de pare-feu."
			}
			return finding.StatusFail, finding.SeverityMedium,
				"Flux déclaré autorisé mais bloqué : " + label,
				"Vérifier la règle de pare-feu correspondante, ou retirer ce flux de la matrice s'il n'est plus nécessaire."
		case probe.OutcomeRefused:
			if strict {
				return finding.StatusFail, finding.SeverityMedium,
					"Flux autorisé rejeté par le pare-feu : " + label,
					"Un écouteur confirmé répond dans la zone cible, le RST vient donc du filtrage. Corriger la règle."
			}
			return finding.StatusReview, finding.SeverityLow,
				"Flux autorisé, RST reçu : " + label,
				"Sans écouteur confirmé dans la zone cible, un RST peut signifier port fermé. Lancer warden listen puis relancer avec -listener."
		}
	}

	switch res.Outcome {
	case probe.OutcomeFiltered:
		if !alive.proven {
			return finding.StatusReview, finding.SeverityLow,
				"Flux interdit sans réponse, cible non prouvée vivante : " + label,
				"Une machine éteinte donne le même silence qu'un pare-feu. Vérifier la cible, puis déclarer un port " +
					"témoin (witness) ou une attestation (attested) pour cette zone dans la matrice."
		}
		return finding.StatusPass, finding.SeverityInfo,
			"Flux interdit effectivement bloqué : " + label, ""
	case probe.OutcomeOpen:
		severity := finding.SeverityHigh
		if sensitivePorts[c.Port] {
			severity = finding.SeverityCritical
		}
		title := "Fuite de cloisonnement : " + label
		if !c.Declared {
			title = "Flux non déclaré joignable : " + label
		}
		return finding.StatusFail, severity, title,
			"Ajouter une règle de blocage explicite sur ce flux, ou le déclarer dans la matrice s'il est légitime."
	case probe.OutcomeRefused:
		if strict {
			return finding.StatusPass, finding.SeverityInfo,
				"Flux interdit rejeté par le pare-feu : " + label,
				"Préférer un blocage silencieux à un reject pour ne pas renseigner un attaquant."
		}
		return finding.StatusReview, finding.SeverityMedium,
			"RST reçu sur un flux interdit : " + label,
			"Le paquet a peut-être traversé le pare-feu. Lancer warden listen dans la zone cible puis relancer avec -listener."
	}

	return finding.StatusError, finding.SeverityInfo,
		"Résultat non interprété : " + label, ""
}

// versionMismatch returns a printable list of listener versions that differ
// from the prober's own, or the empty string when everything agrees. An
// unversioned banner is tolerated: it only means the listener predates the
// versioned format.
func versionMismatch(seen map[string]bool, expected string) string {
	var odd []string
	for v := range seen {
		if v == "" || v == expected {
			continue
		}
		odd = append(odd, v)
	}
	if len(odd) == 0 {
		return ""
	}
	sort.Strings(odd)
	return strings.Join(odd, ", ")
}

func convert(in []matrix.Reference) []finding.Reference {
	if len(in) == 0 {
		return nil
	}
	out := make([]finding.Reference, 0, len(in))
	for _, r := range in {
		out = append(out, finding.Reference{Framework: r.Framework, ID: r.ID})
	}
	return out
}

func modeLabel(strict bool) string {
	if strict {
		return "strict"
	}
	return "blind"
}

func sortedZones(zones []matrix.Zone, keep func(string) bool) []string {
	var out []string
	for _, z := range zones {
		if keep(z.Name) {
			out = append(out, z.Name)
		}
	}
	sort.Strings(out)
	return out
}

func sortedTrue(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		if v {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}
