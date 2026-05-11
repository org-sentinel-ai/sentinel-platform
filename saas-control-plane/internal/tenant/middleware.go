package tenant

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	"github.com/sirupsen/logrus"
)

// contextKey is a private type to avoid collisions.
type contextKey int

const tenantIDKey contextKey = iota

// Config holds middleware settings.
type Config struct {
	// JWTSecret is optional. If empty, only header extraction is used.
	JWTSecret []byte
	// HeaderName defaults to "X-Sentinel-Tenant-ID".
	HeaderName string
}

// Middleware extracts a tenant identifier from an incoming request and
// stores it in request context.
func Middleware(cfg Config) func(http.Handler) http.Handler {
	if cfg.HeaderName == "" {
		cfg.HeaderName = "X-Sentinel-Tenant-ID"
	}
	log := logrus.WithField("component", "tenant-middleware")

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tenantID := extractTenantID(r, cfg)
			if tenantID == "" {
				log.WithField("remote", r.RemoteAddr).Warn("missing tenant id")
				http.Error(w, `{"error":"missing tenant id"}`, http.StatusUnauthorized)
				return
			}
			ctx := context.WithValue(r.Context(), tenantIDKey, tenantID)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// FromContext returns the tenant ID stored in ctx, or "".
func FromContext(ctx context.Context) string {
	if v, ok := ctx.Value(tenantIDKey).(string); ok {
		return v
	}
	return ""
}

func extractTenantID(r *http.Request, cfg Config) string {
	// 1. Header.
	if h := r.Header.Get(cfg.HeaderName); h != "" {
		return strings.TrimSpace(h)
	}

	// 2. JWT from Authorization header.
	auth := r.Header.Get("Authorization")
	if auth == "" {
		return ""
	}
	const prefix = "Bearer "
	if !strings.HasPrefix(auth, prefix) {
		return ""
	}
	tokenStr := strings.TrimPrefix(auth, prefix)
	if len(cfg.JWTSecret) == 0 {
		return ""
	}
	token, err := jwt.Parse(tokenStr, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return cfg.JWTSecret, nil
	})
	if err != nil || !token.Valid {
		return ""
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return ""
	}
	if tid, ok := claims["tenant_id"].(string); ok {
		return tid
	}
	return ""
}
