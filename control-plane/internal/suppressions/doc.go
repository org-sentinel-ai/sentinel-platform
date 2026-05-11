// Package suppressions stores alert suppression rules and answers "should
// this alert be downgraded?" at alert-emit time.
//
// A suppression rule is scoped to one of {service, package, dst_ip}. The
// "value" is matched exactly against the corresponding event field. Multiple
// rules OR together: any matching rule suppresses the alert.
//
// Suppressed alerts are NOT dropped — they are still persisted to the DB
// with severity downgraded to "INFO" so analysts can audit the suppression
// later. The novelty detector consults this store before invoking Slack.
package suppressions
