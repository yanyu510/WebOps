package api

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"sync"
	"time"
)

func randomHexToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func randomURLToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func hashRefreshToken(raw string) string {
	sum := sha256.Sum256([]byte("webops-refresh:" + raw))
	return hex.EncodeToString(sum[:])
}

// ---- Revoked JTI blacklist (in-memory + SQLite persisted) ----

type jtiBlacklist struct {
	mu      sync.RWMutex
	entries map[string]time.Time
}

func newJTIBlacklist(initial map[string]time.Time) *jtiBlacklist {
	m := make(map[string]time.Time, len(initial))
	now := time.Now().UTC()
	for k, exp := range initial {
		if exp.After(now) {
			m[k] = exp
		}
	}
	return &jtiBlacklist{entries: m}
}

func (b *jtiBlacklist) Revoke(jti string, expiresAt time.Time) {
	if jti == "" {
		return
	}
	now := time.Now().UTC()
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.entries) > 1024 {
		for k, exp := range b.entries {
			if !exp.After(now) {
				delete(b.entries, k)
			}
		}
	}
	b.entries[jti] = expiresAt.UTC()
}

func (b *jtiBlacklist) IsRevoked(jti string) bool {
	if jti == "" {
		return false
	}
	b.mu.RLock()
	exp, ok := b.entries[jti]
	b.mu.RUnlock()
	if !ok {
		return false
	}
	return time.Now().UTC().Before(exp)
}

// ---- Token version cache (for instant session revocation with low DB overhead) ----

type cachedTokenVersion struct {
	version   int
	expiresAt time.Time
}

type tokenVersionCache struct {
	mu      sync.RWMutex
	entries map[string]cachedTokenVersion
	ttl     time.Duration
}

func newTokenVersionCache(ttl time.Duration) *tokenVersionCache {
	return &tokenVersionCache{
		entries: make(map[string]cachedTokenVersion),
		ttl:     ttl,
	}
}

func (c *tokenVersionCache) Get(userID string) (int, bool) {
	c.mu.RLock()
	e, ok := c.entries[userID]
	c.mu.RUnlock()
	if !ok || time.Now().After(e.expiresAt) {
		return 0, false
	}
	return e.version, true
}

func (c *tokenVersionCache) Set(userID string, version int) {
	c.mu.Lock()
	c.entries[userID] = cachedTokenVersion{
		version:   version,
		expiresAt: time.Now().Add(c.ttl),
	}
	c.mu.Unlock()
}

func (c *tokenVersionCache) Invalidate(userID string) {
	c.mu.Lock()
	delete(c.entries, userID)
	c.mu.Unlock()
}

// ---- Single-use short-lived tickets for WebSocket & native browser downloads ----

type ticketEntry struct {
	UserID       string
	Username     string
	Role         string
	TokenVersion int
	Path         string
	ExpiresAt    time.Time
}

type oneTimeTicketStore struct {
	mu      sync.Mutex
	tickets map[string]ticketEntry
	ttl     time.Duration
}

func newOneTimeTicketStore(ttl time.Duration) *oneTimeTicketStore {
	return &oneTimeTicketStore{
		tickets: make(map[string]ticketEntry),
		ttl:     ttl,
	}
}

func isTicketEligiblePath(p string) bool {
	if !strings.HasPrefix(p, "/api/") {
		return false
	}
	return strings.HasPrefix(p, "/api/ws/") || strings.HasSuffix(p, "/download")
}

func (s *oneTimeTicketStore) Issue(userID, username, role string, tokenVersion int, reqPath string) (string, error) {
	tok, err := randomHexToken(32)
	if err != nil {
		return "", err
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.tickets) > 512 {
		for k, v := range s.tickets {
			if now.After(v.ExpiresAt) {
				delete(s.tickets, k)
			}
		}
	}
	s.tickets[tok] = ticketEntry{
		UserID:       userID,
		Username:     username,
		Role:         role,
		TokenVersion: tokenVersion,
		Path:         reqPath,
		ExpiresAt:    now.Add(s.ttl),
	}
	return tok, nil
}

// Consume atomically validates and deletes a one-time ticket bound to reqPath.
func (s *oneTimeTicketStore) Consume(ticket, reqPath string) (ticketEntry, bool) {
	if ticket == "" {
		return ticketEntry{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.tickets[ticket]
	if !ok {
		return ticketEntry{}, false
	}
	delete(s.tickets, ticket)
	if time.Now().After(e.ExpiresAt) {
		return ticketEntry{}, false
	}
	if e.Path != reqPath {
		return ticketEntry{}, false
	}
	return e, true
}

// ---- Pending 2FA login challenges & pending 2FA setup secrets ----

type mfaLoginChallenge struct {
	UserID    string
	Username  string
	Attempts  int
	ExpiresAt time.Time
}

type mfaSetupSession struct {
	Secret    string
	ExpiresAt time.Time
}

type mfaStateStore struct {
	mu         sync.Mutex
	challenges map[string]*mfaLoginChallenge
	setups     map[string]mfaSetupSession
}

func newMFAStateStore() *mfaStateStore {
	return &mfaStateStore{
		challenges: make(map[string]*mfaLoginChallenge),
		setups:     make(map[string]mfaSetupSession),
	}
}

func (m *mfaStateStore) CreateChallenge(userID, username string, ttl time.Duration) (string, error) {
	tok, err := randomHexToken(32)
	if err != nil {
		return "", err
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.challenges) > 512 {
		for k, v := range m.challenges {
			if now.After(v.ExpiresAt) {
				delete(m.challenges, k)
			}
		}
	}
	m.challenges[tok] = &mfaLoginChallenge{
		UserID:    userID,
		Username:  username,
		ExpiresAt: now.Add(ttl),
	}
	return tok, nil
}

func (m *mfaStateStore) PeekChallenge(token string) (userID, username string, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch, exists := m.challenges[token]
	if !exists {
		return "", "", false
	}
	if time.Now().After(ch.ExpiresAt) || ch.Attempts >= 5 {
		delete(m.challenges, token)
		return "", "", false
	}
	return ch.UserID, ch.Username, true
}

func (m *mfaStateStore) RecordChallengeFailure(token string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch, exists := m.challenges[token]
	if !exists {
		return
	}
	ch.Attempts++
	if ch.Attempts >= 5 {
		delete(m.challenges, token)
	}
}

func (m *mfaStateStore) ConsumeChallenge(token string) {
	m.mu.Lock()
	delete(m.challenges, token)
	m.mu.Unlock()
}

func (m *mfaStateStore) SaveSetupSecret(userID, secret string, ttl time.Duration) {
	m.mu.Lock()
	m.setups[userID] = mfaSetupSession{
		Secret:    secret,
		ExpiresAt: time.Now().Add(ttl),
	}
	m.mu.Unlock()
}

func (m *mfaStateStore) GetSetupSecret(userID string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.setups[userID]
	if !ok || time.Now().After(s.ExpiresAt) {
		delete(m.setups, userID)
		return "", false
	}
	return s.Secret, true
}

func (m *mfaStateStore) ClearSetupSecret(userID string) {
	m.mu.Lock()
	delete(m.setups, userID)
	m.mu.Unlock()
}

// ---- WebAuthn / Passkey single-use challenge store ----

type webauthnChallenge struct {
	Kind      string // "register" or "login"
	UserID    string // non-empty for register or username-bound login
	Challenge string // base64url (no padding)
	RPID      string
	Origin    string
	ExpiresAt time.Time
}

type webauthnStateStore struct {
	mu         sync.Mutex
	challenges map[string]webauthnChallenge
}

func newWebAuthnStateStore() *webauthnStateStore {
	return &webauthnStateStore{
		challenges: make(map[string]webauthnChallenge),
	}
}

func (w *webauthnStateStore) Create(kind, userID, challengeB64, rpID, origin string, ttl time.Duration) (string, error) {
	id, err := randomHexToken(24)
	if err != nil {
		return "", err
	}
	now := time.Now()
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.challenges) > 512 {
		for k, v := range w.challenges {
			if now.After(v.ExpiresAt) {
				delete(w.challenges, k)
			}
		}
	}
	w.challenges[id] = webauthnChallenge{
		Kind:      kind,
		UserID:    userID,
		Challenge: challengeB64,
		RPID:      rpID,
		Origin:    origin,
		ExpiresAt: now.Add(ttl),
	}
	return id, nil
}

func (w *webauthnStateStore) Consume(challengeID, expectedKind string) (webauthnChallenge, bool) {
	if challengeID == "" {
		return webauthnChallenge{}, false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	ch, ok := w.challenges[challengeID]
	if !ok {
		return webauthnChallenge{}, false
	}
	delete(w.challenges, challengeID)
	if time.Now().After(ch.ExpiresAt) || ch.Kind != expectedKind {
		return webauthnChallenge{}, false
	}
	return ch, true
}
