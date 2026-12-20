package tamamo

import (
	"bytes"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
)

// headerField is one header of an ordered header list. remove marks a header taken
// out (Python: a None value); profile marks a value that came from the profile rather
// than from the caller (Python: _ProfileValue).
type headerField struct {
	name    string
	value   string
	remove  bool
	profile bool
}

// headerList is an ordered header list whose lookups ignore case, as the Python
// package's Headers: a set keeps the first spelling and position of a name.
type headerList []headerField

func (h headerList) index(name string) int {
	for i, f := range h {
		if strings.EqualFold(f.name, name) {
			return i
		}
	}
	return -1
}

func (h headerList) has(name string) bool { return h.index(name) >= 0 }

// get returns the value of name and whether it is present with a value (not removed).
func (h headerList) get(name string) (headerField, bool) {
	if i := h.index(name); i >= 0 {
		return h[i], true
	}
	return headerField{}, false
}

// set puts a field in place of the one with the same name (keeping that one's
// spelling and position) or appends it.
func (h *headerList) set(f headerField) {
	if i := h.index(f.name); i >= 0 {
		f.name = (*h)[i].name
		(*h)[i] = f
		return
	}
	*h = append(*h, f)
}

func (h *headerList) del(name string) {
	out := (*h)[:0]
	for _, f := range *h {
		if !strings.EqualFold(f.name, name) {
			out = append(out, f)
		}
	}
	*h = out
}

func (h headerList) names() []string {
	out := make([]string, len(h))
	for i, f := range h {
		out[i] = f.name
	}
	return out
}

func (h headerList) clone() headerList { return append(headerList(nil), h...) }

// MarshalJSON writes the list as a JSON object in its order (the payload's "headers").
func (h headerList) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, f := range h {
		if i > 0 {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(f.name)
		v, _ := json.Marshal(f.value)
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// fieldsOf turns an http.Header into fields in sorted key order: a nil or empty value
// slice removes the header, multiple values are joined with ", " ("; " for Cookie).
func fieldsOf(h http.Header) []headerField {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]headerField, 0, len(keys))
	for _, k := range keys {
		values := h[k]
		if len(values) == 0 {
			out = append(out, headerField{name: k, remove: true})
			continue
		}
		sep := ", "
		if strings.EqualFold(k, "cookie") {
			sep = "; "
		}
		out = append(out, headerField{name: k, value: strings.Join(values, sep)})
	}
	return out
}

// requestFields is fieldsOf with the headers that names lists first, in that order
// (ContextWithExtraHeaderOrder); the others stay sorted after them.
func requestFields(h http.Header, names []string) []headerField {
	fields := fieldsOf(h)
	if len(names) == 0 {
		return fields
	}
	out := make([]headerField, 0, len(fields))
	taken := make([]bool, len(fields))
	for _, name := range names {
		for i, f := range fields {
			if !taken[i] && strings.EqualFold(f.name, name) {
				out = append(out, f)
				taken[i] = true
			}
		}
	}
	for i, f := range fields {
		if !taken[i] {
			out = append(out, f)
		}
	}
	return out
}

// isToken reports whether s is an RFC 9110 field name.
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// badFieldValue reports a control character other than HTAB in a header value.
func badFieldValue(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c <= 0x08) || (c >= 0x0a && c <= 0x1f) || c == 0x7f {
			return true
		}
	}
	return false
}

func containsFold(list []string, name string) bool {
	for _, s := range list {
		if strings.EqualFold(s, name) {
			return true
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
