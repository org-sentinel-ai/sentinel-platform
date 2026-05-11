package otlp

import "testing"

func TestClassify(t *testing.T) {
	cases := []struct {
		name     string
		attrs    map[string]string
		wantType string
		wantDst  string
	}{
		{
			name:     "grpc with rpc.service",
			attrs:    map[string]string{"rpc.system": "grpc", "rpc.service": "payments.PaymentService"},
			wantType: "grpc",
			wantDst:  "payments.PaymentService",
		},
		{
			name:     "kafka destination",
			attrs:    map[string]string{"messaging.system": "kafka", "messaging.destination": "orders"},
			wantType: "kafka",
			wantDst:  "orders",
		},
		{
			name:     "db.system with name",
			attrs:    map[string]string{"db.system": "postgresql", "db.name": "billing"},
			wantType: "db",
			wantDst:  "billing",
		},
		{
			name:     "http url",
			attrs:    map[string]string{"http.url": "http://users.svc:8080/v1/users"},
			wantType: "http",
			wantDst:  "users.svc",
		},
		{
			name:     "peer.service short-circuits to http",
			attrs:    map[string]string{"peer.service": "auth", "http.method": "GET"},
			wantType: "http",
			wantDst:  "auth",
		},
		{
			name:     "no signal",
			attrs:    map[string]string{},
			wantType: "",
			wantDst:  "",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gotT, gotD := classify(c.attrs)
			if gotT != c.wantType || gotD != c.wantDst {
				t.Fatalf("classify(%v) = (%q,%q), want (%q,%q)", c.attrs, gotT, gotD, c.wantType, c.wantDst)
			}
		})
	}
}
