// Package audit provides read access to the audit_log table. Writes happen
// inline from the policy / suppression / alert handlers so the write is
// committed in the same transaction as the privileged change.
//
// The /api/v1/audit endpoint supports two filters:
//
//	since=<RFC3339>   — return rows newer than this timestamp
//	actor=<string>    — restrict to a single actor
//
// Results are returned newest-first and capped at 500 rows per call.
package audit
