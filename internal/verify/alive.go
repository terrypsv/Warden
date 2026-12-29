// Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.

package verify

import (
	"context"
	"fmt"

	"github.com/terrypsv/Warden/internal/matrix"
	"github.com/terrypsv/Warden/internal/pool"
	"github.com/terrypsv/Warden/internal/probe"
)

// life says whether the target of a zone was up while it was measured. A
// machine that is switched off answers nothing, exactly like a firewall that
// blocks everything: without a sign of life, silence proves nothing.
type life struct {
	proven, attested bool
	// reason is what the report shows to back the answer.
	reason string
}

// Only a completed handshake counts as a sign of life. A reset does not: a
// rejecting firewall sends one on behalf of a machine that may be off.

// witnessPort returns the declared witness of a zone, when the matrix lets
// the source zone reach it. From a zone that is not allowed to, its silence
// is the expected answer and says nothing.
func (r *Runner) witnessPort(z matrix.Zone) int {
	if z.Witness == 0 {
		return 0
	}
	for _, f := range r.Matrix.Flows {
		if f.From != r.Options.From || f.To != z.Base() || f.Proto != matrix.ProtoTCP || f.Action != matrix.ActionAllow {
			continue
		}
		for _, p := range f.Ports {
			if p == z.Witness {
				return p
			}
		}
	}
	return 0
}

// checkPorts probes one port per zone and reports which ones answered.
func (r *Runner) checkPorts(ctx context.Context, zones []matrix.Zone, ports map[string]int) (map[string]bool, error) {
	open := make([]bool, len(zones))
	err := pool.Run(ctx, len(zones), defaultParallel, func(i int) {
		if port := ports[zones[i].Name]; port != 0 {
			open[i] = r.Prober.Check(ctx, zones[i].Probe, string(matrix.ProtoTCP), port).Outcome == probe.OutcomeOpen
		}
	})
	out := make(map[string]bool, len(zones))
	for i, z := range zones {
		out[z.Name] = open[i]
	}
	return out, err
}

// targetZones lists every zone the cases reach, once.
func targetZones(cases []matrix.Case) []matrix.Zone {
	seen := map[string]bool{}
	var out []matrix.Zone
	for _, c := range cases {
		if !seen[c.To.Name] {
			seen[c.To.Name] = true
			out = append(out, c.To)
		}
	}
	return out
}

// signsOfLife settles every zone once the measurement is over. before holds
// the answers of the declared witnesses, taken first. The port that proved a
// target alive is probed again here, so a target lost on the way is seen.
func (r *Runner) signsOfLife(ctx context.Context, zones []matrix.Zone, witnesses map[string]int, before map[string]bool,
	cases []matrix.Case, results []probe.Result) (map[string]life, error) {
	ports := make(map[string]int, len(zones))
	for name, port := range witnesses {
		ports[name] = port
	}
	for i, c := range cases {
		if ports[c.To.Name] == 0 && c.Proto == matrix.ProtoTCP && results[i].Outcome == probe.OutcomeOpen {
			ports[c.To.Name] = c.Port
		}
	}
	after, err := r.checkPorts(ctx, zones, ports)
	if err != nil {
		return nil, err
	}

	out := make(map[string]life, len(zones))
	for _, z := range zones {
		port, declared := ports[z.Name], witnesses[z.Name] != 0
		switch {
		case declared && !before[z.Name]:
			out[z.Name] = life{reason: fmt.Sprintf("le témoin tcp/%d ne répondait pas avant la mesure", port)}
		case port != 0 && !after[z.Name]:
			out[z.Name] = life{reason: fmt.Sprintf("tcp/%d ne répondait plus après la mesure", port)}
		case declared:
			out[z.Name] = life{proven: true, reason: fmt.Sprintf("témoin tcp/%d ouvert avant et après la mesure", port)}
		case port != 0:
			out[z.Name] = life{proven: true, reason: fmt.Sprintf("tcp/%d ouvert pendant et après la mesure", port)}
		case z.Attested != "":
			out[z.Name] = life{proven: true, attested: true, reason: "attestation de l'opérateur, " + z.Attested}
		default:
			out[z.Name] = life{reason: "aucun port n'a répondu"}
		}
	}
	return out, nil
}
