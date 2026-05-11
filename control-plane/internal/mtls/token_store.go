package mtls

import (
	"sync"

	"github.com/google/uuid"
)

// TokenStore generates and consumes one-time install tokens.
type TokenStore struct {
	mu     sync.Mutex
	tokens map[string]bool // true = consumed
}

// NewTokenStore creates a new token store.
func NewTokenStore() *TokenStore {
	return &TokenStore{tokens: make(map[string]bool)}
}

// Generate creates a new one-time token.
func (s *TokenStore) Generate() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	tok := uuid.New().String()
	s.tokens[tok] = false
	return tok
}

// Consume marks a token as used. Returns false if the token does not
// exist or has already been consumed.
func (s *TokenStore) Consume(token string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	used, ok := s.tokens[token]
	if !ok || used {
		return false
	}
	s.tokens[token] = true
	return true
}
