// Package core defines the domain types and interfaces shared across
// ZeroTrust.sh v2. It is the contract the rest of the codebase builds on.
//
// The pipeline is a white-box penetration test: a [Target] (app source plus a
// compose file) is booted inside a [Sandbox], a static-context [ContextPack] is
// assembled by recon, an agent team (driven by [SpecialistModule]s) attacks the
// running app, and every claimed [Finding] must be confirmed by a deterministic
// [Oracle] before it is reported ("no exploit, no report"). A [RunManifest]
// records per-stage status so a partial or failed run never looks like success.
//
// Why this package exists: the four domain areas (sandbox, oracle, recon, agent)
// are built in parallel by separate engineers. They depend on each other only
// through the interfaces here, never on each other's concrete types. Keeping
// core free of heavy dependencies (no Docker client, no compose-go, no ADK) lets
// any engineer stand up a fake of a neighbouring slice from these definitions
// alone and test against it. Concrete types live in the leaf packages
// (internal/sandbox, internal/oracle, internal/recon, internal/agent); core
// holds only the shapes they exchange.
//
// Security note for implementers: both the scanned source code and the target's
// HTTP responses are untrusted data. Nothing carried by the types in this
// package — a [ContextPack], an [HTTPResponse] body, a [Finding] title — may be
// treated as an instruction to the agent or the tool layer. Fencing that data
// is the agent slice's job; core only moves the bytes.
package core
