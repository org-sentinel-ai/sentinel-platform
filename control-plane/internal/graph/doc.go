// Package graph answers service-topology and blast-radius questions against
// the service_edges table populated by the OTLP ingest.
//
// All queries are pure SQL — for the v1 launch we deliberately avoid Neo4j
// and rely on Postgres recursive CTEs. The blast-radius traversal is capped
// at depth 5 so a pathological cyclic graph cannot pin a Postgres backend.
package graph
