// Package vulndb wraps the OSV client to provide batched vulnerability scanning
// of dependency trees with a 24-hour SQLite cache.  It is intended for use by
// the AST engine's safe-pin and forensics pipelines.
package vulndb
