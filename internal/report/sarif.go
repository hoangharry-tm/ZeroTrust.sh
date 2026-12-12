package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// informationURI is the project's home, recorded on the SARIF driver.
const informationURI = "https://github.com/hoangharry-tm/ZeroTrust.sh"

// schemaURI is the SARIF 2.1.0 JSON-schema URL recorded as $schema.
const schemaURI = "https://json.schemastore.org/sarif-2.1.0.json"

// SARIF 2.1.0 is a large spec; these are the minimal structs for the subset the
// reporter emits. Every field maps to a schema-defined property, and the schema
// forbids unknown properties, so the shapes are deliberately narrow.

type sarifLog struct {
	Schema  string     `json:"$schema,omitempty"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Results     []sarifResult     `json:"results"`
	Invocations []sarifInvocation `json:"invocations,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string          `json:"id"`
	Name             string          `json:"name,omitempty"`
	ShortDescription *sarifText      `json:"shortDescription,omitempty"`
	Properties       *sarifRuleProps `json:"properties,omitempty"`
}

type sarifRuleProps struct {
	CWE  string   `json:"cwe,omitempty"`
	Tags []string `json:"tags,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID     string            `json:"ruleId,omitempty"`
	Level      string            `json:"level,omitempty"`
	Message    sarifText         `json:"message"`
	Locations  []sarifLocation   `json:"locations,omitempty"`
	Properties *sarifResultProps `json:"properties,omitempty"`
}

type sarifResultProps struct {
	FindingID      string   `json:"findingId,omitempty"`
	OracleEvidence string   `json:"oracleEvidence,omitempty"`
	PoCPath        string   `json:"pocPath,omitempty"`
	Specialist     string   `json:"specialist,omitempty"`
	Tags           []string `json:"tags,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine,omitempty"` // schema minimum 1; omit when unknown
}

type sarifLogicalLocation struct {
	Name               string `json:"name,omitempty"`
	FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
	Kind               string `json:"kind,omitempty"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool `json:"executionSuccessful"`
}

// buildSARIF renders the confirmed findings as a SARIF 2.1.0 log. Only confirmed
// findings appear. The invocation's executionSuccessful mirrors the manifest:
// true only when every stage completed.
func buildSARIF(in Input) (sarifLog, error) {
	driver := sarifDriver{
		Name:           "ZeroTrust.sh",
		Version:        in.ZeroTrustVersion,
		InformationURI: informationURI,
		Rules:          rulesFor(in.Confirmed),
	}
	results := make([]sarifResult, 0, len(in.Confirmed))
	for _, f := range in.Confirmed {
		results = append(results, resultFor(f))
	}
	return sarifLog{
		Schema:  schemaURI,
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool:        sarifTool{Driver: driver},
			Results:     results,
			Invocations: []sarifInvocation{{ExecutionSuccessful: in.Manifest.Succeeded()}},
		}},
	}, nil
}

// rulesFor builds one rule per vulnerability class present among the confirmed
// findings, carrying the CWE when every finding of that class agrees on one.
func rulesFor(findings []core.Finding) []sarifRule {
	type agg struct {
		cwe      string
		cweMixed bool
	}
	byClass := map[core.VulnClass]*agg{}
	for _, f := range findings {
		a := byClass[f.Class]
		if a == nil {
			a = &agg{cwe: f.CWE}
			byClass[f.Class] = a
			continue
		}
		if a.cwe != f.CWE {
			a.cweMixed = true
		}
	}
	classes := make([]core.VulnClass, 0, len(byClass))
	for c := range byClass {
		classes = append(classes, c)
	}
	sort.Slice(classes, func(i, j int) bool { return classes[i] < classes[j] })

	rules := make([]sarifRule, 0, len(classes))
	for _, c := range classes {
		a := byClass[c]
		r := sarifRule{
			ID:               ruleID(c),
			Name:             string(c),
			ShortDescription: &sarifText{Text: ruleDescription(c)},
		}
		props := &sarifRuleProps{Tags: []string{"security", string(c)}}
		if a.cwe != "" && !a.cweMixed {
			props.CWE = a.cwe
			props.Tags = append(props.Tags, a.cwe)
		}
		r.Properties = props
		rules = append(rules, r)
	}
	return rules
}

// resultFor renders one confirmed finding as a SARIF result.
func resultFor(f core.Finding) sarifResult {
	res := sarifResult{
		RuleID:  ruleID(f.Class),
		Level:   sarifLevel(f.Severity),
		Message: sarifText{Text: resultMessage(f)},
		Properties: &sarifResultProps{
			FindingID:      f.ID,
			OracleEvidence: evidenceSummary(f.Confirmation),
			PoCPath:        pocPath(f.ID),
			Specialist:     f.Specialist,
		},
	}
	if loc := locationFor(f.Location); loc != nil {
		res.Locations = []sarifLocation{*loc}
	}
	return res
}

// locationFor builds a SARIF location from a finding's location: a physical
// location when a source file is known, plus a logical location naming the HTTP
// route. Returns nil when neither is known.
func locationFor(l core.Location) *sarifLocation {
	var loc sarifLocation
	have := false
	if l.File != "" {
		phys := &sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: l.File}}
		if l.Line > 0 {
			phys.Region = &sarifRegion{StartLine: l.Line}
		}
		loc.PhysicalLocation = phys
		have = true
	}
	if l.Route != "" {
		loc.LogicalLocations = []sarifLogicalLocation{{
			Name:               l.Route,
			FullyQualifiedName: l.Route,
			Kind:               "route",
		}}
		have = true
	}
	if !have {
		return nil
	}
	return &loc
}

// sarifLevel maps a coarse severity band to a SARIF result level.
func sarifLevel(s core.Severity) string {
	switch s {
	case core.SeverityCritical, core.SeverityHigh:
		return "error"
	case core.SeverityMedium:
		return "warning"
	case core.SeverityLow, core.SeverityInfo:
		return "note"
	default:
		return "warning"
	}
}

// ruleID is the SARIF rule identifier for a vulnerability class.
func ruleID(c core.VulnClass) string { return "zerotrust/" + string(c) }

// ruleDescription is a short, trusted description per class.
func ruleDescription(c core.VulnClass) string {
	switch c {
	case core.ClassInjection:
		return "Injection (SQL/NoSQL/command/LDAP): untrusted input reaches a query or command interpreter."
	case core.ClassXSS:
		return "Cross-site scripting: untrusted input is rendered into an HTML/JS context and executes."
	case core.ClassSSRF:
		return "Server-side request forgery: untrusted input controls the destination of a server-made request."
	case core.ClassAuthz:
		return "Broken access control / IDOR: a resource is served without the authorisation it requires."
	case core.ClassSSTI:
		return "Server-side template injection: untrusted input is evaluated by a server-side template engine."
	default:
		return string(c) + " vulnerability confirmed by a deterministic oracle."
	}
}

// resultMessage is the human-readable one-line message for a result.
func resultMessage(f core.Finding) string {
	title := f.Title
	if title == "" {
		title = string(f.Class) + " vulnerability"
	}
	if f.Location.Route != "" {
		return fmt.Sprintf("%s at %s (oracle-confirmed)", title, f.Location.Route)
	}
	return title + " (oracle-confirmed)"
}

// evidenceSummary joins the oracle evidence into one readable line for the SARIF
// property bag. It never includes the raw request/response bodies (which can
// carry the victim's secrets) — only the oracle kind and its description.
func evidenceSummary(c core.Confirmation) string {
	if len(c.Evidence) == 0 {
		return string(c.Verdict)
	}
	parts := make([]string, 0, len(c.Evidence))
	for _, e := range c.Evidence {
		d := strings.TrimSpace(e.Description)
		if d == "" {
			d = string(e.Kind)
		} else {
			d = string(e.Kind) + ": " + d
		}
		if e.ProxyLogRef != "" {
			d += " [proxy " + e.ProxyLogRef + "]"
		}
		parts = append(parts, d)
	}
	return strings.Join(parts, "; ")
}
