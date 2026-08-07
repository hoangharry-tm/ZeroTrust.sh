// Copyright 2026 Minh Hoang Ton
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package cpg_engine wraps the Joern CPG engine HTTP API (Apache 2.0) and
// exposes the Code Property Graph as a small, provider-agnostic interface
// ([Graph]). See joern.go for the full package documentation (architecture,
// subprocess lifecycle, security contract, incremental patching).
//
// This file defines the public surface: construct a [Client] with [New],
// build a graph with [Client.BuildCPG] or [Client.LoadCPG], then call
// [Client.Graph] to get a [Graph] for querying. Everything else — the Joern
// DSL query builders, the HTTP wire protocol, JSON parsing — is unexported.
package cpg_engine

// NodeType classifies a CPG vertex by its structural role.
type NodeType string

// NodeType constants for CPG vertex classification.
const (
	NodeMethod      NodeType = "METHOD"
	NodeCall        NodeType = "CALL"
	NodeIdentifier  NodeType = "IDENTIFIER"
	NodeParameter   NodeType = "PARAMETER"
	NodeLiteral     NodeType = "LITERAL"
	NodeReturn      NodeType = "RETURN"
	NodeBlock       NodeType = "BLOCK"
	NodeFieldAccess NodeType = "FIELD_ACCESS"
	NodeControlFlow NodeType = "CONTROL_STRUCTURE"
)

// EdgeType classifies a directed relationship between two CPG nodes.
type EdgeType string

// EdgeType constants for CPG directed-relationship classification.
const (
	EdgeAST   EdgeType = "AST"   // abstract syntax tree containment
	EdgeCFG   EdgeType = "CFG"   // control-flow successor
	EdgePDG   EdgeType = "PDG"   // program-dependence (data + control)
	EdgeCall  EdgeType = "CALL"  // inter-procedural call edge
	EdgeReach EdgeType = "REACH" // reaching-definition (taint propagation)
)

// SinkKind categorises a dangerous sink node found during pre-flagging.
// Tree-sitter pre-flags these before the CPG build so they are always in scope.
type SinkKind string

// SinkKind constants for dangerous sink classification.
const (
	SinkSQL             SinkKind = "sql"             // database query sink
	SinkCommand         SinkKind = "command"         // OS command execution sink
	SinkDeserialization SinkKind = "deserialization" // unsafe deserialization
	SinkFileWrite       SinkKind = "file_write"      // arbitrary file write
	SinkTemplate        SinkKind = "template"        // server-side template injection
	SinkRedirect        SinkKind = "redirect"        // open redirect
	SinkEval            SinkKind = "eval"            // dynamic code evaluation
	SinkUnknown         SinkKind = "unknown"         // unclassified sink; callers should not score these as SQL
)

// Node is a single vertex in the Code Property Graph.
type Node struct {
	// ID is the Joern-assigned vertex identifier.
	ID string
	// Type classifies the node's structural role.
	Type NodeType
	// Name is the symbol name (function name, variable name, literal value, etc.).
	Name string
	// File is the source file path (relative to project root).
	File string
	// Line is the 1-based line number.
	Line int
	// EndLine is the 1-based line number of the node's closing line (e.g. a
	// METHOD node's final `}`), taken directly from Joern's own AST
	// (lineNumberEnd). Zero when Joern did not report an end line for this
	// node type (only METHOD queries currently populate it) or when the
	// query was served from the DB-backed fast path, which does not yet
	// carry EndLine. Callers that need a function's real source range should
	// prefer EndLine over any heuristic re-derivation from source text, and
	// treat EndLine<=0 as "unknown, fall back".
	EndLine int
	// Language is the detected source language (e.g. "python", "java", "go").
	Language string
	// Code is the raw source snippet for this node (populated on demand).
	Code string
}

// Edge is a directed relationship between two CPG nodes.
type Edge struct {
	FromID string
	ToID   string
	// Type is one of the EdgeType constants above.
	Type EdgeType
	// Label carries optional PDG variable names or taint labels.
	Label string
}

// CallGraph maps each function identifier to the identifiers of functions it calls.
type CallGraph map[string][]string

// TaintSource describes an untrusted data entry point.
type TaintSource struct {
	// NodeID is the CPG node that introduces untrusted data.
	NodeID string
	// Kind describes the source type (e.g. "http_param", "env_var", "file_read").
	Kind string
	// Name is the identifier at the source node (parameter name or call name).
	Name string
	// File and Line locate the source in the codebase.
	File string
	Line int
}

// TaintSink describes a dangerous data-consumption point.
type TaintSink struct {
	// NodeID is the CPG node that consumes (potentially tainted) data.
	NodeID string
	// Name is the call name at the sink node (e.g. "executeQuery").
	Name string
	// Kind is one of the SinkKind constants.
	Kind SinkKind
	// File and Line locate the sink in the codebase.
	File string
	Line int
}

// TaintPath is a single source-to-sink data-flow path returned by taint analysis.
type TaintPath struct {
	// Source is the untrusted-data entry point.
	Source TaintSource
	// Sink is the dangerous consumption point.
	Sink TaintSink
	// IntermediateNodes are the CPG nodes traversed between source and sink,
	// in order of traversal.
	IntermediateNodes []Node
	// Sanitized is true when at least one sanitizer node was detected on the path.
	Sanitized bool
}

// Graph is the read interface shared by both detection paths.
// The Joern HTTP client in this package is the only implementation.
//
// Both Deterministic and Reasoning acquire a Graph from Client.Graph() immediately
// after BuildCPG completes; they share the same underlying connection.
type Graph interface {
	// QueryNodes returns all nodes of the given type across all files.
	QueryNodes(nodeType NodeType) ([]Node, error)

	// QueryNodesByFile returns all nodes of nodeType in the given source file.
	// relPath is relative to the project root.
	QueryNodesByFile(relPath string, nodeType NodeType) ([]Node, error)

	// QueryEdges returns directed edges where fromID and toID match.
	// Pass "" to match any node on that side (wildcard).
	QueryEdges(fromID, toID string) ([]Edge, error)

	// GetCallGraph returns the full inter-procedural call graph.
	GetCallGraph() (CallGraph, error)

	// GetCallers returns all functions that directly call functionID.
	GetCallers(functionID string) ([]Node, error)

	// GetCallees returns all functions directly called by functionID.
	GetCallees(functionID string) ([]Node, error)

	// GetParameters returns the PARAMETER nodes belonging to the method with
	// the given node ID, in declaration order. Node.Code carries the
	// parameter's declared type + name (Joern's parameter.code); Node.Name
	// carries the bare parameter name. Used by IDOR parameter-provenance
	// analysis to determine which of a surface's parameters are externally
	// suppliable (request-bound) versus internally generated.
	GetParameters(functionID string) ([]Node, error)

	// GetNeighboursAtDepth performs a BFS from rootID up to depth hops
	// in both caller and callee directions. Used by the incremental CPG patch
	// and the Call Chain Context Assembler.
	GetNeighboursAtDepth(rootID string, depth int) ([]Node, error)

	// TaintPaths runs inter-procedural taint analysis from each source to each
	// sink and returns all discovered source-to-sink paths.
	// Sanitizer nodes on a path set TaintPath.Sanitized = true.
	TaintPaths(sources []TaintSource, sinks []TaintSink) ([]TaintPath, error)

	// ProjectWideTaintPaths runs taint analysis across all surface methods in a
	// single project-wide query. Returns all discovered source-to-sink paths.
	// lang is the detected source language (e.g. "java", "javascript", "python", "go").
	ProjectWideTaintPaths(surfaceIDs []string, lang string) ([]TaintPath, error)

	// PreFlaggedSinks returns all dangerous sink nodes that Tree-sitter
	// flagged before the CPG build. These are always in scope regardless of
	// module segmentation mode.
	PreFlaggedSinks() ([]TaintSink, error)
}
