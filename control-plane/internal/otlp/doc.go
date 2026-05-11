// Package otlp accepts OpenTelemetry traces over HTTP and persists the
// service-to-service edges they imply into the service_edges table.
//
// Wire protocol: OTLP/HTTP (binary protobuf via go.opentelemetry.io/proto/otlp
// or application/json). The handler exposes POST /v1/traces and returns the
// standard OTLP `ExportTraceServiceResponse`.
//
// Edge extraction heuristic (from the OTel semantic conventions):
//
//   - rpc.system == "grpc"                            → grpc
//   - messaging.system == "kafka"                     → kafka
//   - db.system present                               → db
//   - http.url or http.method present                 → http
//
// The destination service is inferred from peer.service / rpc.service /
// http.url host / db.name in that priority order. Spans we can't classify are
// silently dropped — they're noise for the graph view.
//
// Writes are coalesced through an in-memory buffer with a 1-minute flush
// window so high-RPS service edges don't hot-row the DB.
package otlp
