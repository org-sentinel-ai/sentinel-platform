// Package drift implements the capability-drift detector described in
// PRD §2.4 (Virtual Patching).
//
// Lifecycle per alert:
//
//  1. The novelty detector emits an Alert candidate for an event tied to a
//     specific (ecosystem, package, version).
//  2. The drift detector consults the AST engine (HTTP GET
//     {AST_ENGINE_URL}/v1/capabilities?ecosystem=...&package=...&version=...)
//     for the declared capability set. The response is cached in-process for
//     24 hours keyed by the tuple.
//  3. The runtime capability is derived from the event (e.g. a tcp_connect
//     syscall implies NETWORK_EGRESS).
//  4. If the runtime capability is NOT in the declared set, drift = true and
//     the alert severity is bumped one level.
//  5. If the AST engine is unreachable, drift detection is skipped and the
//     alert flows unmodified. We never block the alert pipeline on AST.
package drift
