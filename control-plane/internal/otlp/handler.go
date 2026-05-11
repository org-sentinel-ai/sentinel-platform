package otlp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
	collectortrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonv1 "go.opentelemetry.io/proto/otlp/common/v1"
	tracev1 "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// Handler is the OTLP/HTTP receiver. It returns an http.Handler suitable for
// mounting at POST /v1/traces.
type Handler struct {
	store *EdgeStore
	log   *logrus.Entry
}

func NewHandler(store *EdgeStore) *Handler {
	return &Handler{store: store, log: logrus.WithField("component", "otlp-handler")}
}

const maxBodyBytes = 8 * 1024 * 1024 // 8 MiB; OTLP/HTTP default limit

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
	if err != nil {
		http.Error(w, "read body: "+err.Error(), http.StatusBadRequest)
		return
	}

	req := &collectortrace.ExportTraceServiceRequest{}
	ct := r.Header.Get("Content-Type")
	switch {
	case strings.Contains(ct, "application/json"):
		if err := protojson.Unmarshal(body, req); err != nil {
			http.Error(w, "protojson: "+err.Error(), http.StatusBadRequest)
			return
		}
	default: // assume binary protobuf (OTLP default)
		if err := proto.Unmarshal(body, req); err != nil {
			http.Error(w, "proto: "+err.Error(), http.StatusBadRequest)
			return
		}
	}

	for _, rs := range req.ResourceSpans {
		src := serviceNameFromResource(rs.Resource)
		for _, ss := range rs.ScopeSpans {
			for _, span := range ss.Spans {
				h.processSpan(src, span)
			}
		}
	}

	// OTLP/HTTP wants application/x-protobuf — but most clients accept JSON
	// too. Return an empty ExportTraceServiceResponse.
	resp := &collectortrace.ExportTraceServiceResponse{}
	out, _ := proto.Marshal(resp)
	w.Header().Set("Content-Type", "application/x-protobuf")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

func (h *Handler) processSpan(src string, span *tracev1.Span) {
	if span == nil {
		return
	}
	attrs := flattenAttrs(span.Attributes)
	edgeType, dst := classify(attrs)
	if edgeType == "" || dst == "" {
		return
	}
	if src == "" {
		src = "unknown"
	}
	h.store.Record(Edge{
		Src:      src,
		Dst:      dst,
		Type:     edgeType,
		LastSeen: time.Now(),
		Count:    1,
	})
}

// serviceNameFromResource finds the "service.name" attribute on the resource.
func serviceNameFromResource(res interface {
	GetAttributes() []*commonv1.KeyValue
}) string {
	if res == nil {
		return ""
	}
	for _, kv := range res.GetAttributes() {
		if kv.GetKey() == "service.name" {
			return stringValue(kv.GetValue())
		}
	}
	return ""
}

func flattenAttrs(kvs []*commonv1.KeyValue) map[string]string {
	out := make(map[string]string, len(kvs))
	for _, kv := range kvs {
		out[kv.GetKey()] = stringValue(kv.GetValue())
	}
	return out
}

func stringValue(v *commonv1.AnyValue) string {
	if v == nil {
		return ""
	}
	switch val := v.Value.(type) {
	case *commonv1.AnyValue_StringValue:
		return val.StringValue
	case *commonv1.AnyValue_IntValue:
		return jsonNumber(val.IntValue)
	case *commonv1.AnyValue_DoubleValue:
		return jsonNumber(val.DoubleValue)
	case *commonv1.AnyValue_BoolValue:
		if val.BoolValue {
			return "true"
		}
		return "false"
	}
	return ""
}

func jsonNumber(n interface{}) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// classify inspects the attribute bag and decides the edge type plus the
// destination service name.
func classify(attrs map[string]string) (edgeType, dst string) {
	// Highest specificity first.
	if peer := attrs["peer.service"]; peer != "" {
		// Type is whichever protocol layer we see.
		switch {
		case attrs["rpc.system"] == "grpc":
			return "grpc", peer
		case attrs["messaging.system"] == "kafka":
			return "kafka", peer
		case attrs["db.system"] != "":
			return "db", peer
		case attrs["http.url"] != "" || attrs["http.method"] != "":
			return "http", peer
		default:
			return "http", peer
		}
	}
	if attrs["rpc.system"] == "grpc" {
		if svc := attrs["rpc.service"]; svc != "" {
			return "grpc", svc
		}
	}
	if attrs["messaging.system"] == "kafka" {
		if dest := attrs["messaging.destination"]; dest != "" {
			return "kafka", dest
		}
		if dest := attrs["messaging.destination.name"]; dest != "" {
			return "kafka", dest
		}
	}
	if attrs["db.system"] != "" {
		if name := attrs["db.name"]; name != "" {
			return "db", name
		}
		return "db", attrs["db.system"]
	}
	if u := attrs["http.url"]; u != "" {
		if host := hostFromURL(u); host != "" {
			return "http", host
		}
	}
	if host := attrs["server.address"]; host != "" {
		return "http", host
	}
	if host := attrs["net.peer.name"]; host != "" {
		return "http", host
	}
	return "", ""
}

func hostFromURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}
