package tamamo

import (
	"sync"
	"time"
)

// jarCookie is one cookie of a session's jar, in the engine's wire form (the "jar"
// payload field and the "jarDelta" result field; tamamo/cookies.py _snapshot).
type jarCookie struct {
	Name     string  `json:"name"`
	Value    string  `json:"value"`
	Domain   string  `json:"domain"`
	Path     string  `json:"path"`
	Expires  float64 `json:"expires"` // Unix seconds, 0 for a session cookie
	Secure   bool    `json:"secure"`
	HTTPOnly bool    `json:"httpOnly"`
	HostOnly bool    `json:"hostOnly"`
	SameSite string  `json:"sameSite"`
}

// jarChange is one entry of "jarDelta": a cookie the server set, or deleted.
type jarChange struct {
	Name     string   `json:"name"`
	Value    string   `json:"value"`
	Domain   string   `json:"domain"`
	Path     string   `json:"path"`
	Expires  *float64 `json:"expires"`
	Secure   bool     `json:"secure"`
	HTTPOnly bool     `json:"httpOnly"`
	HostOnly bool     `json:"hostOnly"`
	SameSite string   `json:"sameSite"`
	Deleted  bool     `json:"deleted"`
}

// cookieJar is the session's persistent jar. The engine sees a snapshot per request
// and reports what changed; the jar applies the changes in order, as the Python
// CookieJar does (_applyNative).
type cookieJar struct {
	mu    sync.Mutex
	items []jarCookie
}

// snapshot: the cookies that have not expired, in the order they were set.
func (j *cookieJar) snapshot() []jarCookie {
	j.mu.Lock()
	defer j.mu.Unlock()
	now := float64(time.Now().UnixNano()) / 1e9
	out := make([]jarCookie, 0, len(j.items))
	for _, c := range j.items {
		if c.Name != "" && !(c.Expires != 0 && c.Expires <= now) {
			out = append(out, c)
		}
	}
	return out
}

// apply merges a request's jarDelta.
func (j *cookieJar) apply(delta []jarChange) {
	if len(delta) == 0 {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, d := range delta {
		path := d.Path
		if path == "" {
			path = "/"
		}
		kept := j.items[:0]
		for _, c := range j.items {
			if !(c.Name == d.Name && c.Domain == d.Domain && c.Path == path) {
				kept = append(kept, c)
			}
		}
		j.items = kept
		if d.Deleted {
			continue
		}
		c := jarCookie{Name: d.Name, Value: d.Value, Domain: d.Domain, Path: path, Secure: d.Secure,
			HTTPOnly: d.HTTPOnly, HostOnly: d.HostOnly && d.Domain != "", SameSite: d.SameSite}
		if d.Expires != nil {
			c.Expires = *d.Expires
		}
		j.items = append(j.items, c)
	}
}
