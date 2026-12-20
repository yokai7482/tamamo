package tamamo

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// The payload fixtures (tests/fixtures/go_payloads.json.gz, written by
// scripts/go_payload_fixtures.py) record what the Python package sends to the engine
// for a set of sessions and requests. The Go package must send the same.

type fixtureCase struct {
	Name    string `json:"name"`
	Session struct {
		Profile      string      `json:"profile"`
		OS           string      `json:"os"`
		HeaderStyle  string      `json:"headerStyle"`
		Proxy        string      `json:"proxy"`
		HeaderOrder  []string    `json:"headerOrder"`
		HTTPVersion  string      `json:"httpVersion"`
		ForceHTTP1   bool        `json:"forceHttp1"`
		DisableHTTP3 bool        `json:"disableHttp3"`
		Timeout      float64     `json:"timeout"`
		JA3          string      `json:"ja3"`
		UDPProxy     string      `json:"udpProxy"`
		KeepALPN     bool        `json:"keepAlpn"`
		Headers      [][2]string `json:"headers"`
		Transport    bool        `json:"transport"`
		Env          [][2]string `json:"env"`
		TrustEnv     *bool       `json:"trustEnv"`
		Direct       bool        `json:"direct"`
		NoProxy      any         `json:"noProxy"`
		Jar          []struct {
			Name   string `json:"name"`
			Value  string `json:"value"`
			Domain string `json:"domain"`
		} `json:"jar"`
	} `json:"session"`
	Request struct {
		Method  string       `json:"method"`
		URL     string       `json:"url"`
		Headers [][2]*string `json:"headers"`
		Body    *string      `json:"body"`
		Order   []string     `json:"order"`
		Host    *string      `json:"host"`
	} `json:"request"`
	Payload json.RawMessage `json:"payload"`
	Body    *string         `json:"body"`
	Error   string          `json:"error"`
}

func loadFixtures(t *testing.T) []fixtureCase {
	t.Helper()
	f, err := os.Open("tests/fixtures/go_payloads.json.gz")
	if errors.Is(err, fs.ErrNotExist) {
		// a source archive without the Python tests: the parity check runs in the repository
		t.Skip("tests/fixtures/go_payloads.json.gz is absent; run scripts/go_payload_fixtures.py to make it")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []fixtureCase `json:"cases"`
	}
	if err := json.NewDecoder(zr).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	return doc.Cases
}

// fixtureSession is the session of a case, built with the public options.
func fixtureSession(c *fixtureCase) (*Session, error) {
	spec := c.Session
	var opts []Option
	if spec.Profile != "" {
		opts = append(opts, WithProfile(spec.Profile))
	}
	if spec.OS != "" {
		opts = append(opts, WithOS(spec.OS))
	}
	if spec.HeaderStyle != "" {
		opts = append(opts, WithHeaderStyle(spec.HeaderStyle))
	}
	if spec.Proxy != "" {
		opts = append(opts, WithProxy(spec.Proxy))
	}
	// the environment the fixture gives (Python reads it the same), else none
	trust := spec.Env != nil
	if spec.TrustEnv != nil {
		trust = *spec.TrustEnv
	}
	env := []string{}
	for _, kv := range spec.Env {
		env = append(env, kv[0]+"="+kv[1])
	}
	opts = append(opts, WithTrustEnv(trust), withEnviron(env))
	if spec.Direct {
		opts = append(opts, WithProxy(""))
	}
	switch v := spec.NoProxy.(type) {
	case string:
		opts = append(opts, WithNoProxy(v))
	case []any:
		hosts := []string{}
		for _, h := range v {
			hosts = append(hosts, h.(string))
		}
		opts = append(opts, WithNoProxy(hosts...))
	}
	if spec.HeaderOrder != nil {
		opts = append(opts, WithHeaderOrder(spec.HeaderOrder...))
	}
	if spec.HTTPVersion != "" {
		opts = append(opts, WithHTTPVersion(spec.HTTPVersion))
	}
	if spec.ForceHTTP1 {
		opts = append(opts, WithForceHTTP1())
	}
	if spec.DisableHTTP3 {
		opts = append(opts, WithDisableHTTP3())
	}
	if spec.Timeout != 0 {
		opts = append(opts, WithTimeout(Timeouts{Total: time.Duration(spec.Timeout * float64(time.Second))}))
	}
	if spec.JA3 != "" {
		opts = append(opts, WithJA3(CustomTLS{JA3: spec.JA3}))
	}
	if spec.UDPProxy != "" {
		opts = append(opts, WithUDPProxy(spec.UDPProxy))
	}
	if spec.KeepALPN {
		opts = append(opts, WithKeepALPN())
	}
	if spec.Headers != nil {
		h := http.Header{}
		for _, kv := range spec.Headers {
			h[kv[0]] = append(h[kv[0]], kv[1])
		}
		opts = append(opts, WithHeaders(h))
	}
	if spec.Transport {
		tr, err := NewTransport(opts...)
		if err != nil {
			return nil, err
		}
		return tr.s, nil
	}
	s, err := NewSession(opts...)
	if err != nil {
		return nil, err
	}
	for _, ck := range spec.Jar {
		s.jar.apply([]jarChange{{Name: ck.Name, Value: ck.Value, Domain: ck.Domain, Path: "/"}})
	}
	return s, nil
}

// fixturePlan builds the payload of a case's request as Session.Do does.
func fixturePlan(s *Session, c *fixtureCase) (*requestPlan, error) {
	spec := c.Request
	var body io.Reader
	if spec.Body != nil {
		body = strings.NewReader(*spec.Body)
	}
	req, err := http.NewRequest(spec.Method, spec.URL, body)
	if err != nil {
		return nil, err
	}
	// Python's headers= dict keeps the order its keys were set in
	var names []string
	for _, kv := range spec.Headers {
		names = append(names, *kv[0])
		if kv[1] == nil {
			req.Header[*kv[0]] = nil
		} else {
			req.Header[*kv[0]] = append(req.Header[*kv[0]], *kv[1])
		}
	}
	req = req.WithContext(ContextWithExtraHeaderOrder(req.Context(), names...))
	if spec.Host != nil {
		req.Host = *spec.Host
	}
	rb, _, err := readRequestBody(req)
	if err != nil {
		return nil, err
	}
	return s.buildRequest(req, spec.Order, s.timeouts, rb, "fixture")
}

// ordered is a JSON value decoded with the key order of its objects kept.
type ordered struct {
	keys   []string
	fields map[string]any
}

// decodeOrdered decodes JSON keeping the order of object keys (as an *ordered).
func decodeOrdered(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return decodeValue(dec)
}

func decodeValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch d := tok.(type) {
	case json.Delim:
		switch d {
		case '{':
			o := &ordered{fields: map[string]any{}}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return nil, err
				}
				v, err := decodeValue(dec)
				if err != nil {
					return nil, err
				}
				key := k.(string)
				o.keys = append(o.keys, key)
				o.fields[key] = v
			}
			_, err := dec.Token()
			return o, err
		case '[':
			list := []any{}
			for dec.More() {
				v, err := decodeValue(dec)
				if err != nil {
					return nil, err
				}
				list = append(list, v)
			}
			_, err := dec.Token()
			return list, err
		}
	case json.Number:
		// 7.5 s as 7500 or 7500.0: compare numbers by value
		f, _ := d.Float64()
		return f, nil
	}
	return tok, nil
}

// ignoredKey: the ids of the request and the session differ by run.
func ignoredKey(k string) bool { return strings.HasSuffix(k, "Id") }

// diffJSON lists the differences between want and got (from decodeOrdered) under path.
// orderedAt: the paths of objects whose key order counts (the headers).
func diffJSON(path string, want, got any, out *[]string) {
	switch w := want.(type) {
	case *ordered:
		g, ok := got.(*ordered)
		if !ok {
			*out = append(*out, fmt.Sprintf("%s: want object, got %s", path, show(got)))
			return
		}
		var wk, gk []string
		for _, k := range w.keys {
			if !ignoredKey(k) {
				wk = append(wk, k)
			}
		}
		for _, k := range g.keys {
			if !ignoredKey(k) {
				gk = append(gk, k)
			}
		}
		if path == "headers" && !reflect.DeepEqual(wk, gk) {
			*out = append(*out, fmt.Sprintf("headers: key order\n   want %v\n    got %v", wk, gk))
		}
		keys := map[string]bool{}
		for _, k := range append(append([]string(nil), wk...), gk...) {
			keys[k] = true
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			wv, inW := w.fields[k]
			gv, inG := g.fields[k]
			p := k
			if path != "" {
				p = path + "." + k
			}
			switch {
			case !inW:
				*out = append(*out, fmt.Sprintf("%s: unexpected %s", p, show(gv)))
			case !inG:
				*out = append(*out, fmt.Sprintf("%s: missing (want %s)", p, show(wv)))
			default:
				diffJSON(p, wv, gv, out)
			}
		}
	case []any:
		g, ok := got.([]any)
		if !ok || len(g) != len(w) {
			*out = append(*out, fmt.Sprintf("%s: want %s, got %s", path, show(want), show(got)))
			return
		}
		for i := range w {
			diffJSON(fmt.Sprintf("%s[%d]", path, i), w[i], g[i], out)
		}
	default:
		if !reflect.DeepEqual(want, got) {
			*out = append(*out, fmt.Sprintf("%s: want %s, got %s", path, show(want), show(got)))
		}
	}
}

func show(v any) string {
	switch v := v.(type) {
	case *ordered:
		parts := make([]string, 0, len(v.keys))
		for _, k := range v.keys {
			parts = append(parts, fmt.Sprintf("%q:%s", k, show(v.fields[k])))
		}
		return "{" + strings.Join(parts, ",") + "}"
	case []any:
		parts := make([]string, 0, len(v))
		for _, e := range v {
			parts = append(parts, show(e))
		}
		return "[" + strings.Join(parts, ",") + "]"
	case string:
		return fmt.Sprintf("%q", v)
	default:
		return fmt.Sprint(v)
	}
}

func TestPayloadParity(t *testing.T) {
	cases := loadFixtures(t)
	if len(cases) < 1000 {
		t.Fatalf("only %d fixture cases", len(cases))
	}
	failed, compared := 0, 0
	for i := range cases {
		c := &cases[i]
		problems := checkCase(c)
		if c.Error == "" {
			compared++
		}
		if len(problems) == 0 {
			continue
		}
		failed++
		if failed <= 25 {
			t.Errorf("%s:\n  %s", c.Name, strings.Join(problems, "\n  "))
		}
	}
	if failed > 0 {
		t.Errorf("%d of %d cases differ", failed, len(cases))
	}
	t.Logf("%d cases: %d payloads compared, %d errors expected", len(cases), compared, len(cases)-compared)
}

func checkCase(c *fixtureCase) []string {
	s, err := fixtureSession(c)
	var plan *requestPlan
	if err == nil {
		defer s.Close()
		plan, err = fixturePlan(s, c)
	}
	if c.Error != "" {
		if err == nil {
			return []string{"Python raised " + c.Error + "; Go did not"}
		}
		return nil
	}
	if err != nil {
		return []string{"Go: " + err.Error()}
	}
	data, err := json.Marshal(plan.payload)
	if err != nil {
		return []string{"marshal: " + err.Error()}
	}
	got, err := decodeOrdered(data)
	if err != nil {
		return []string{"decode Go payload: " + err.Error()}
	}
	want, err := decodeOrdered(c.Payload)
	if err != nil {
		return []string{"decode fixture: " + err.Error()}
	}
	var problems []string
	diffJSON("", want, got, &problems)
	wantBody, gotBody := "", string(plan.body.data)
	if c.Body != nil {
		wantBody = *c.Body
	}
	if wantBody != gotBody || (c.Body == nil) != (plan.body.data == nil) {
		problems = append(problems, fmt.Sprintf("body: want %v, got %q", c.Body, gotBody))
	}
	return problems
}
