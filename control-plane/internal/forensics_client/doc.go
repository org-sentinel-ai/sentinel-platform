// Package forensics_client is the async outbound client that hands an alert
// envelope to the LLM forensics service and persists the structured response
// (PostMortem, SafePinPatch, SlackCard) back onto the alert row.
//
// The pipeline is intentionally non-blocking:
//
//  1. The novelty detector creates an alert and calls Enqueue.
//  2. A bounded queue (default 1024) buffers requests; if full, the request
//     is dropped with a warning log.
//  3. A pool of worker goroutines drains the queue, POSTs to {FORENSICS_URL},
//     and writes the response back to the alerts row via the alerts.Store
//     update helper.
//
// Failures (HTTP timeout, 5xx) are logged but do not retry — the forensics
// service is best-effort enrichment, not a critical path.
package forensics_client
