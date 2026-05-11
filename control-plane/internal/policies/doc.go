// Package policies implements the SentinelPolicy schema, a directory watcher
// that hot-reloads policy files via fsnotify, a CRUD store backed by Postgres,
// and an audit trail of every change.
//
// The lifecycle of a policy is:
//
//  1. A YAML file lands in the configured policies directory.
//  2. fsnotify wakes the watcher; the file is parsed and validated.
//  3. On success, the policy is upserted into Postgres and broadcast to any
//     subscribed agents via the gRPC WatchPolicies stream. An audit_log row
//     records the change.
//  4. On parse/validation failure the policy is logged with a structured
//     error and is NOT applied — the prior version (if any) stays in force.
//
// Validation rules:
//   - apiVersion must equal "sentinel.ai/v1".
//   - kind must equal "SentinelPolicy".
//   - metadata.name must be non-empty and unique within a load batch.
//   - spec.action must be "shadow" or "block".
//   - spec.expiresAt, if present, must parse as RFC3339.
//   - spec.match.dstCidr, if present, must parse as a CIDR.
package policies
