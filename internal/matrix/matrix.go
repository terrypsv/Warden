// Copyright (c) 2026 Terry Passave. All rights reserved.
// Proprietary and confidential. Unauthorized use is prohibited.

// Package matrix loads and validates the declarative flow matrix: the
// authoritative statement of which network flows are supposed to be
// permitted between zones. Everything Warden checks derives from it.
package matrix

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"sort"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/terrypsv/Warden/internal/pool"
)

// SchemaVersion is the only matrix schema version this build understands.
const SchemaVersion = 1

// maxFileSize is far above any hand-written matrix. It stops a wrong path,
// such as a disk image, from being read whole into memory.
const maxFileSize = 1 << 20

// DefaultSweepPorts is used when the matrix does not define sweep_ports.
// These are the ports whose exposure across a zone boundary is most likely
// to matter: remote access, SMB, RDP, WinRM, common web listeners, and the
// Active Directory services an attacker reaches for first.
var DefaultSweepPorts = []int{22, 80, 88, 135, 139, 389, 443, 445, 464, 3268, 3269, 3389, 5985, 8080}

// Action is the expected outcome for a flow.
type Action string

const (
	ActionAllow Action = "allow"
	ActionDeny  Action = "deny"
)

// Proto is the transport under test.
type Proto string

const (
	ProtoTCP  Proto = "tcp"
	ProtoUDP  Proto = "udp"
	ProtoICMP Proto = "icmp"
)

// Family is the address family a zone is tested over.
//
// It is explicit and defaults to IPv4 because "tcp" alone lets the resolver
// decide: the same matrix could then be measured over v4 on one host and v6
// on another, and a dual-stacked target can be firewalled on one family and
// wide open on the other. A segmentation tool that cannot say which family
// it measured is not saying much.
type Family string

const (
	FamilyIPv4 Family = "ipv4"
	FamilyIPv6 Family = "ipv6"
)

// Reference attaches an external framework identifier to a flow so findings
// can be traced back to a control. Frameworks and identifiers are free text
// on purpose: the operator owns the mapping, Warden does not invent one.
type Reference struct {
	Framework string `yaml:"framework" json:"framework"`
	ID        string `yaml:"id" json:"id"`
}

// Zone is a network segment with a reachable probe endpoint inside it.
type Zone struct {
	Name   string `yaml:"name"`
	CIDR   string `yaml:"cidr"`
	Probe  string `yaml:"probe"`
	Family Family `yaml:"family"`
	Note   string `yaml:"note"`
	// CIDR6 and Probe6 give an IPv4 zone its IPv6 side. Both sides are then
	// measured, with separate verdicts: a host is often filtered on one
	// family and forgotten on the other.
	CIDR6  string `yaml:"cidr6"`
	Probe6 string `yaml:"probe6"`
	// Witness is a TCP port of the probe address that must answer whenever
	// the matrix allows it, proving that the target is up.
	Witness int `yaml:"witness"`
	// Attested is the operator's word that the target is up, for a zone so
	// isolated that no port can prove it. It is copied into the report.
	Attested string `yaml:"attested"`
}

// ipv6Suffix names the IPv6 side of a zone wherever zones are listed. No
// declared zone may end with it.
const ipv6Suffix = "/ipv6"

// Segments returns the zone as it has to be measured: one entry per family.
// The IPv6 side is a zone of its own, so nothing proven on one family, a
// listener or a sign of life, is ever credited to the other.
func (z Zone) Segments() []Zone {
	if z.Probe6 == "" {
		return []Zone{z}
	}
	six := z
	six.Name, six.CIDR, six.Probe, six.Family = z.Name+ipv6Suffix, z.CIDR6, z.Probe6, FamilyIPv6
	six.CIDR6, six.Probe6 = "", ""
	z.CIDR6, z.Probe6 = "", ""
	return []Zone{z, six}
}

// Base is the name of the zone as the matrix declares it.
func (z Zone) Base() string { return BaseName(z.Name) }

// BaseName removes what Segments added to a zone name.
func BaseName(name string) string { return strings.TrimSuffix(name, ipv6Suffix) }

// Network returns the dial network for TCP probes toward this zone.
func (z Zone) Network() string {
	if z.Family == FamilyIPv6 {
		return "tcp6"
	}
	return "tcp4"
}

// Flow is one declared intent between two zones.
type Flow struct {
	From       string      `yaml:"from"`
	To         string      `yaml:"to"`
	Proto      Proto       `yaml:"proto"`
	Ports      []int       `yaml:"ports"`
	Action     Action      `yaml:"action"`
	Comment    string      `yaml:"comment"`
	References []Reference `yaml:"references"`
}

// Matrix is the whole declaration.
type Matrix struct {
	Version    int    `yaml:"version"`
	Default    Action `yaml:"default"`
	SweepPorts []int  `yaml:"sweep_ports"`
	Zones      []Zone `yaml:"zones"`
	Flows      []Flow `yaml:"flows"`
}

// Load reads, parses and validates a matrix file.
func Load(path string) (*Matrix, error) {
	f, err := os.Open(path) // #nosec G304 -- le chemin vient de l'operateur, avec ses propres droits
	if err != nil {
		return nil, fmt.Errorf("lecture de la matrice : %w", err)
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("lecture de la matrice : %w", err)
	}
	if len(raw) > maxFileSize {
		return nil, fmt.Errorf("lecture de la matrice : %q dépasse %d octets", path, maxFileSize)
	}
	return Parse(raw)
}

// Parse validates a matrix already held in memory.
func Parse(raw []byte) (*Matrix, error) {
	var m Matrix
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("analyse de la matrice : %w", err)
	}
	// A second document would be ignored in silence, along with its flows.
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("analyse de la matrice : un seul document YAML est attendu")
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// Validate rejects a matrix that cannot be tested unambiguously. It is
// deliberately strict: a silently mistyped zone name would turn a real leak
// into a passing check, which is worse than no tool at all.
func (m *Matrix) Validate() error {
	if m.Version != SchemaVersion {
		return fmt.Errorf("version de matrice %d non prise en charge, %d attendue", m.Version, SchemaVersion)
	}
	switch m.Default {
	case ActionAllow, ActionDeny:
	default:
		return fmt.Errorf("default vaut %q ou %q, %q reçu", ActionAllow, ActionDeny, m.Default)
	}
	if len(m.Zones) < 2 {
		return fmt.Errorf("il faut au moins deux zones, %d déclarée", len(m.Zones))
	}

	known := make(map[string]bool, len(m.Zones))
	for i := range m.Zones {
		z := &m.Zones[i]
		if z.Name == "" {
			return fmt.Errorf("zone %d, nom vide", i)
		}
		if strings.ContainsFunc(z.Name, func(r rune) bool { return !unicode.IsPrint(r) }) {
			return fmt.Errorf("zone %d, le nom %q contient un caractère de contrôle", i, z.Name)
		}
		if strings.HasSuffix(z.Name, ipv6Suffix) {
			return fmt.Errorf("zone %q, la fin %s est réservée. Déclarer cidr6 et probe6 dans la zone", z.Name, ipv6Suffix)
		}
		if known[z.Name] {
			return fmt.Errorf("zone %q déclarée deux fois", z.Name)
		}
		known[z.Name] = true

		switch z.Family {
		case "":
			z.Family = FamilyIPv4
		case FamilyIPv4, FamilyIPv6:
		default:
			return fmt.Errorf("zone %q, family vaut %q ou %q, %q reçu",
				z.Name, FamilyIPv4, FamilyIPv6, z.Family)
		}

		if (z.CIDR6 == "") != (z.Probe6 == "") {
			return fmt.Errorf("zone %q, cidr6 et probe6 vont ensemble", z.Name)
		}
		if z.CIDR6 != "" && z.Family != FamilyIPv4 {
			return fmt.Errorf("zone %q, déjà en IPv6. cidr6 et probe6 complètent une zone IPv4", z.Name)
		}
		for _, side := range z.Segments() {
			if err := side.validateAddresses(); err != nil {
				return err
			}
		}
	}

	if err := m.validateLife(); err != nil {
		return err
	}

	for _, p := range m.SweepPorts {
		if p < 1 || p > 65535 {
			return fmt.Errorf("sweep_ports, port hors plage %d", p)
		}
	}

	seenKey := make(map[string]bool)
	for i, f := range m.Flows {
		if !known[f.From] {
			return fmt.Errorf("flux %d, zone source inconnue %q", i, f.From)
		}
		if !known[f.To] {
			return fmt.Errorf("flux %d, zone de destination inconnue %q", i, f.To)
		}
		if f.From == f.To {
			return fmt.Errorf("flux %d, la source et la destination sont la même zone %q", i, f.From)
		}
		switch f.Proto {
		case ProtoTCP, ProtoUDP:
			if len(f.Ports) == 0 {
				return fmt.Errorf("flux %d (%s -> %s), %s demande au moins un port", i, f.From, f.To, f.Proto)
			}
			for _, p := range f.Ports {
				if p < 1 || p > 65535 {
					return fmt.Errorf("flux %d (%s -> %s), port hors plage %d", i, f.From, f.To, p)
				}
			}
		case ProtoICMP:
			if len(f.Ports) != 0 {
				return fmt.Errorf("flux %d (%s -> %s), icmp ne prend pas de port", i, f.From, f.To)
			}
		default:
			return fmt.Errorf("flux %d, protocole non pris en charge %q", i, f.Proto)
		}
		switch f.Action {
		case ActionAllow, ActionDeny:
		default:
			return fmt.Errorf("flux %d, action vaut %q ou %q, %q reçu", i, ActionAllow, ActionDeny, f.Action)
		}
		for _, k := range f.keys() {
			if seenKey[k] {
				return fmt.Errorf("flux %d, %s est déclaré plusieurs fois", i, k)
			}
			seenKey[k] = true
		}
	}
	return nil
}

func (z Zone) validateAddresses() error {
	ip, network, err := net.ParseCIDR(z.CIDR)
	if err != nil {
		return fmt.Errorf("zone %q, cidr invalide %q", z.Name, z.CIDR)
	}
	if isIPv4(ip) != (z.Family == FamilyIPv4) {
		return fmt.Errorf("zone %q, le cidr %s ne correspond pas à la famille %s", z.Name, z.CIDR, z.Family)
	}
	probe := net.ParseIP(z.Probe)
	if probe == nil {
		return fmt.Errorf("zone %q, probe doit être une adresse IP seule, %q reçu", z.Name, z.Probe)
	}
	if isIPv4(probe) != (z.Family == FamilyIPv4) {
		return fmt.Errorf("zone %q, l'adresse probe %s ne correspond pas à la famille %s", z.Name, z.Probe, z.Family)
	}
	if !network.Contains(probe) {
		return fmt.Errorf("zone %q, l'adresse probe %s est hors de %s", z.Name, z.Probe, z.CIDR)
	}
	return nil
}

// maxAttested keeps an attestation to a sentence.
const maxAttested = 200

// validateLife checks the two ways of proving that a target is up. A witness
// no flow allows would never answer, and would turn every verdict into doubt.
func (m *Matrix) validateLife() error {
	for _, z := range m.Zones {
		if len(z.Attested) > maxAttested || strings.ContainsFunc(z.Attested, func(r rune) bool { return !unicode.IsPrint(r) }) {
			return fmt.Errorf("zone %q, attested attend une phrase de %d octets au plus, sans retour à la ligne", z.Name, maxAttested)
		}
		if z.Witness == 0 {
			continue
		}
		if z.Witness < 0 || z.Witness > 65535 {
			return fmt.Errorf("zone %q, witness hors plage %d", z.Name, z.Witness)
		}
		if !slices.ContainsFunc(m.Flows, func(f Flow) bool {
			return f.To == z.Name && f.Proto == ProtoTCP && f.Action == ActionAllow && slices.Contains(f.Ports, z.Witness)
		}) {
			return fmt.Errorf("zone %q, aucun flux autorisé ne mène au témoin tcp/%d", z.Name, z.Witness)
		}
	}
	return nil
}

// Zone returns the zone with the given name.
func (m *Matrix) Zone(name string) (Zone, bool) {
	for _, z := range m.Zones {
		if z.Name == name {
			return z, true
		}
	}
	return Zone{}, false
}

// Targets lists what is measured from a zone, one entry per zone and family.
// to restricts it to one zone, empty means all of them.
func (m *Matrix) Targets(from, to string) []Zone {
	var out []Zone
	for _, z := range m.Zones {
		if z.Name != from && (to == "" || z.Name == to) {
			out = append(out, z.Segments()...)
		}
	}
	return out
}

// Case is one concrete check to execute.
type Case struct {
	Key        string
	From       Zone
	To         Zone
	Proto      Proto
	Port       int
	Expected   Action
	Declared   bool
	Comment    string
	References []Reference
}

// Network is the dial network for this case: the address family of the
// destination zone for TCP, the bare protocol name otherwise.
func (c Case) Network() string {
	if c.Proto != ProtoTCP {
		return string(c.Proto)
	}
	return c.To.Network()
}

// Cases expands the matrix into the checks runnable from a single source
// zone. Declared flows yield one case per port. Every remaining
// (destination, sweep port) pair yields an undeclared case carrying the
// default action: that is how flows nobody wrote down get discovered, which
// is the entire point of the tool.
func (m *Matrix) Cases(from string) ([]Case, error) {
	src, ok := m.Zone(from)
	if !ok {
		return nil, fmt.Errorf("zone source inconnue, %q", from)
	}

	sweep := m.SweepPorts
	if len(sweep) == 0 {
		sweep = DefaultSweepPorts
	}
	// Counted before expanding: past the ceiling, the expansion itself is
	// what would exhaust memory.
	targets := m.Targets(from, "")
	total := len(targets) * len(sweep)
	for _, f := range m.Flows {
		if f.From == from {
			total += 2 * max(1, len(f.Ports))
		}
	}
	if total > pool.MaxChecks {
		return nil, fmt.Errorf("%d contrôles demandés depuis la zone %q, maximum %d. Réduire sweep_ports ou découper la matrice",
			total, from, pool.MaxChecks)
	}

	var cases []Case
	covered := make(map[string]bool)

	for _, f := range m.Flows {
		if f.From != from {
			continue
		}
		dst, _ := m.Zone(f.To)
		sides := dst.Segments()
		if f.Proto == ProtoICMP {
			k := flowKey(f.From, f.To, ProtoICMP, 0)
			covered[k] = true
			cases = append(cases, Case{
				Key: k, From: src, To: sides[0], Proto: ProtoICMP,
				Expected: f.Action, Declared: true,
				Comment: f.Comment, References: f.References,
			})
			continue
		}
		if f.Proto != ProtoTCP {
			sides = sides[:1] // not measured on any family, once is enough
		}
		// A declared flow states an intent, whatever the family it uses.
		for _, side := range sides {
			for _, p := range f.Ports {
				k := flowKey(f.From, side.Name, f.Proto, p)
				covered[k] = true
				cases = append(cases, Case{
					Key: k, From: src, To: side, Proto: f.Proto, Port: p,
					Expected: f.Action, Declared: true,
					Comment: f.Comment, References: f.References,
				})
			}
		}
	}

	for _, dst := range targets {
		for _, p := range sweep {
			k := flowKey(from, dst.Name, ProtoTCP, p)
			if covered[k] {
				continue
			}
			covered[k] = true
			cases = append(cases, Case{
				Key: k, From: src, To: dst, Proto: ProtoTCP, Port: p,
				Expected: m.Default, Declared: false,
			})
		}
	}

	sort.Slice(cases, func(i, j int) bool { return cases[i].Key < cases[j].Key })
	return cases, nil
}

func (f Flow) keys() []string {
	if f.Proto == ProtoICMP {
		return []string{flowKey(f.From, f.To, ProtoICMP, 0)}
	}
	out := make([]string, 0, len(f.Ports))
	for _, p := range f.Ports {
		out = append(out, flowKey(f.From, f.To, f.Proto, p))
	}
	return out
}

func flowKey(from, to string, proto Proto, port int) string {
	if proto == ProtoICMP {
		return fmt.Sprintf("%s->%s:icmp", from, to)
	}
	return fmt.Sprintf("%s->%s:%s/%d", from, to, proto, port)
}

func isIPv4(ip net.IP) bool {
	return ip.To4() != nil
}
