package tls_client

import (
	"container/list"
	"net"
	"sync"

	tls "github.com/yokai7482/tamamo/native/third_party/utls"
)

// tamamo: the TLS session cache of a browser instead of crypto/tls's LRU cache.
//
// crypto/tls keeps one session per server name and hands it out again and again.
// Browsers key sessions by host and port and use a TLS 1.3 session once: Chrome takes
// the newest (SSLClientSessionCache, SSL_SESSION_should_be_single_use) and reuses a
// TLS 1.2 ticket; Firefox keeps two per host and port, takes the oldest and uses a
// TLS 1.2 ticket once too (SSLTokensCache). QUIC sessions carry transport parameters
// and are kept apart from TCP ones. Captures of Chrome 160 and Firefox 162.

// SessionCachePolicy is how a session cache keeps and hands out sessions.
type SessionCachePolicy struct {
	// PerKey: sessions kept per host, port and protocol, the newest first (crypto/tls: 1).
	PerKey int
	// SingleUse: a TLS 1.3 session is handed out once, as in Chrome and Firefox.
	SingleUse bool
	// SingleUseTLS12: a TLS 1.2 session is handed out once too, as in Firefox.
	SingleUseTLS12 bool
	// OldestFirst: the oldest session of a key is handed out first, as in Firefox.
	OldestFirst bool
}

// DefaultSessionCachePolicy is crypto/tls's: one session per key, reused.
var DefaultSessionCachePolicy = SessionCachePolicy{PerKey: 1}

// SessionCache is a ClientSessionCache with a policy. Scope gives the view of one
// protocol and port, which the dialers hand to each connection.
type SessionCache struct {
	mu       sync.Mutex
	policy   SessionCachePolicy
	capacity int
	entries  map[string]*list.Element
	lru      *list.List // of *sessionEntry, the most recent first
}

type sessionEntry struct {
	key      string
	sessions []*tls.ClientSessionState // the newest first
}

// NewSessionCache returns a cache of up to capacity keys.
func NewSessionCache(capacity int, policy SessionCachePolicy) *SessionCache {
	if capacity < 1 {
		capacity = 64
	}
	if policy.PerKey < 1 {
		policy.PerKey = 1
	}
	return &SessionCache{policy: policy, capacity: capacity, entries: map[string]*list.Element{}, lru: list.New()}
}

// Get returns the newest session of key (the oldest with OldestFirst). A single-use
// session leaves the cache.
func (c *SessionCache) Get(key string) (*tls.ClientSessionState, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	e := el.Value.(*sessionEntry)
	i := 0
	if c.policy.OldestFirst {
		i = len(e.sessions) - 1
	}
	cs := e.sessions[i]
	if v := cs.Vers(); (c.policy.SingleUse && v == tls.VersionTLS13) || (c.policy.SingleUseTLS12 && v != tls.VersionTLS13) {
		e.sessions = append(e.sessions[:i:i], e.sessions[i+1:]...)
		if len(e.sessions) == 0 {
			c.lru.Remove(el)
			delete(c.entries, key)
			return cs, true
		}
	}
	c.lru.MoveToFront(el)
	return cs, true
}

// Put adds a session to key, the newest first; nil drops every session of key (what
// crypto/tls does after a failed resumption).
func (c *SessionCache) Put(key string, cs *tls.ClientSessionState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.entries[key]
	if cs == nil {
		if ok {
			c.lru.Remove(el)
			delete(c.entries, key)
		}
		return
	}
	if ok {
		e := el.Value.(*sessionEntry)
		e.sessions = append([]*tls.ClientSessionState{cs}, e.sessions...)
		if len(e.sessions) > c.policy.PerKey {
			e.sessions = e.sessions[:c.policy.PerKey]
		}
		c.lru.MoveToFront(el)
		return
	}
	c.entries[key] = c.lru.PushFront(&sessionEntry{key: key, sessions: []*tls.ClientSessionState{cs}})
	if c.lru.Len() > c.capacity {
		last := c.lru.Back()
		c.lru.Remove(last)
		delete(c.entries, last.Value.(*sessionEntry).key)
	}
}

// Len is the number of sessions in the cache.
func (c *SessionCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for el := c.lru.Front(); el != nil; el = el.Next() {
		n += len(el.Value.(*sessionEntry).sessions)
	}
	return n
}

// Scope is the cache of one protocol and port ("tcp/443", "quic/443"): crypto/tls
// looks sessions up by server name only.
func (c *SessionCache) Scope(scope string) tls.ClientSessionCache {
	return scopedSessionCache{c: c, scope: scope}
}

type scopedSessionCache struct {
	c     *SessionCache
	scope string
}

func (s scopedSessionCache) Get(key string) (*tls.ClientSessionState, bool) {
	return s.c.Get(s.scope + " " + key)
}

func (s scopedSessionCache) Put(key string, cs *tls.ClientSessionState) {
	s.c.Put(s.scope+" "+key, cs)
}

// ScopedSessionCache is the view of cache for one protocol ("tcp", "quic") and the port
// of addr (443 without one); a cache without scopes is returned as it is.
func ScopedSessionCache(cache tls.ClientSessionCache, protocol, addr string) tls.ClientSessionCache {
	s, ok := cache.(interface {
		Scope(string) tls.ClientSessionCache
	})
	if !ok {
		return cache
	}
	port := "443"
	if _, p, err := net.SplitHostPort(addr); err == nil && p != "" {
		port = p
	}
	return s.Scope(protocol + "/" + port)
}
