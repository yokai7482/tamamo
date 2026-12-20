package tamamo

import (
	"net/http"
	"regexp"
	"sort"
	"strings"
)

// profileInfo is one profile's row of profileTable (profiles_gen.go, generated from
// tamamo/profiles.py by scripts/go_profiles_gen.py).
type profileInfo struct {
	name            string
	defaultOS       string // validate_os(None, name)
	androidOnly     bool   // chrome_*_android: Android only
	style           string // resolve_header_style(name, None)
	resumes         bool   // resumes_by_default
	chromiumMajor   int    // chromium_major, 0 for none
	h2Priority      bool   // _h2Priority: "priority: u=0, i" over HTTP/2
	http3           bool   // a captured HTTP/3 fingerprint (_HTTP3_PROFILES)
	fetchMetadata   bool   // SAFARI_FETCH_METADATA: Safari 18+ and Chrome on iOS 26+
	safari16        bool   // _SAFARI_16: the order depends on the set of headers
	reloadSiteFirst bool   // _SAFARI_RELOAD_SITE_FIRST
	appleH2Priority string // APPLE_H2_PRIORITY
	noHTTP2         string // NO_HTTP2: why the client never speaks HTTP/2
	noHTTP3         string // NO_HTTP3: why the client never speaks HTTP/3
	androidTLS      string // _native_identifier(name, "android")
	dalvikUA        string // dalvik_user_agent(name)
	headers         [4]int // index into headerSets per clientOSes entry, -1 if not valid
}

var profileIndex = func() map[string]*profileInfo {
	m := make(map[string]*profileInfo, len(profileTable))
	for i := range profileTable {
		m[profileTable[i].name] = &profileTable[i]
	}
	return m
}()

// Profiles returns the names of the client profiles, as WithProfile takes them.
func Profiles() []string {
	out := make([]string, len(profileTable))
	for i, p := range profileTable {
		out[i] = p.name
	}
	return out
}

// DefaultHeaders returns the default headers of a profile on a client OS ("" for the
// profile's default OS) and their order, as a session sends them before WithHeaders.
// The okhttp and HttpURLConnection profiles have none: their HTTP layer adds its own.
func DefaultHeaders(profile, os string) (http.Header, []string, error) {
	name, err := validateProfile(profile)
	if err != nil {
		return nil, nil, err
	}
	osName, err := validateOS(os, name)
	if err != nil {
		return nil, nil, err
	}
	fields := defaultHeaderList(name, osName, profileIndex[name].style)
	h := make(http.Header, len(fields))
	order := make([]string, 0, len(fields))
	for _, f := range fields {
		h[f.name] = append(h[f.name], f.value) // the profile's spelling, not canonicalized
		order = append(order, f.name)
	}
	return h, order, nil
}

// validateProfile: "" is the latest Chrome; an unknown name is an error that suggests
// close ones (profiles.validate).
func validateProfile(name string) (string, error) {
	if name == "" {
		return latestChrome, nil
	}
	if _, ok := profileIndex[name]; ok {
		return name, nil
	}
	return "", configError("unknown client_identifier %q; did you mean: %s", name,
		strings.Join(closeProfiles(name, 3), ", "))
}

// closeProfiles: the n names most like name (difflib's ratio, as profiles.validate).
func closeProfiles(name string, n int) []string {
	type scored struct {
		name  string
		score float64
	}
	var all []scored
	for _, p := range profileTable {
		if s := similarity(name, p.name); s >= 0.35 {
			all = append(all, scored{p.name, s})
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].score > all[j].score })
	out := []string{}
	for i := 0; i < len(all) && i < n; i++ {
		out = append(out, all[i].name)
	}
	return out
}

// similarity is 2*M/T with M the length of the longest common subsequence.
func similarity(a, b string) float64 {
	if a == "" && b == "" {
		return 1
	}
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for i := 1; i <= len(a); i++ {
		for j := 1; j <= len(b); j++ {
			switch {
			case a[i-1] == b[j-1]:
				cur[j] = prev[j-1] + 1
			case prev[j] >= cur[j-1]:
				cur[j] = prev[j]
			default:
				cur[j] = cur[j-1]
			}
		}
		prev, cur = cur, prev
	}
	return 2 * float64(prev[len(b)]) / float64(len(a)+len(b))
}

// validateOS: "" derives the profile's OS; Chrome-on-Android captures take "android"
// only (profiles.validate_os).
func validateOS(value, profile string) (string, error) {
	p := profileIndex[profile]
	if value == "" {
		if p == nil {
			return "windows", nil
		}
		return p.defaultOS, nil
	}
	normalized := strings.ToLower(value)
	if !contains(clientOSes, normalized) {
		return "", configError("unknown client_os %q; expected one of: %s", value, strings.Join(clientOSes, ", "))
	}
	if p != nil && p.androidOnly && normalized != "android" {
		return "", configError("client_os=%q with %q: its ClientHello is that of Chrome on Android, captured on "+
			"Android only; use client_os='android' or a desktop chrome_* profile", value, profile)
	}
	return normalized, nil
}

// resolveHeaderStyle: "" is the profile's style (okhttp, urlconnection or raw).
func resolveHeaderStyle(profile, style string) (string, error) {
	if style == "" {
		if p := profileIndex[profile]; p != nil {
			return p.style, nil
		}
		return "raw", nil
	}
	normalized := strings.ToLower(style)
	switch normalized {
	case "okhttp", "urlconnection", "raw":
		return normalized, nil
	}
	return "", configError("unknown header_style %q; expected one of: okhttp, urlconnection, raw", style)
}

func layerStyle(style string) bool { return style == "okhttp" || style == "urlconnection" }

// resumesByDefault: whether the profile's client resumes TLS sessions.
func resumesByDefault(profile string) bool {
	p := profileIndex[profile]
	return p != nil && p.resumes
}

// nativeIdentifier is the profile the engine builds for profile on osName.
func nativeIdentifier(profile, osName string) string {
	if p := profileIndex[profile]; p != nil && osName == "android" {
		return p.androidTLS
	}
	return profile
}

func dalvikUserAgent(identifier string) string {
	if p := profileIndex[identifier]; p != nil {
		return p.dalvikUA
	}
	return dalvikDefaultUA
}

// defaultHeaderList: the profile's default headers on osName; none for the layer styles.
func defaultHeaderList(profile, osName, style string) headerList {
	p := profileIndex[profile]
	if p == nil || layerStyle(style) {
		return nil
	}
	i := p.headers[indexOf(clientOSes, osName)]
	if i < 0 {
		return nil
	}
	out := make(headerList, len(headerSets[i]))
	for j, kv := range headerSets[i] {
		out[j] = headerField{name: kv[0], value: kv[1]}
	}
	return out
}

func indexOf(list []string, s string) int {
	for i, v := range list {
		if v == s {
			return i
		}
	}
	return -1
}

func chromiumMajor(profile string) int {
	if p := profileIndex[profile]; p != nil {
		return p.chromiumMajor
	}
	return 0
}

var chromiumBuild = regexp.MustCompile(`^(chrome|edge|brave|opera)_(\d+)(?:_PSK)?$`)

// h2Priority: Chromium 124+ sends "priority: u=0, i" over HTTP/2 (_h2Priority).
// identity is the profile, or "*chrome" / "" for a custom fingerprint.
func h2Priority(identity string) bool {
	if identity == "*chrome" {
		return true
	}
	if p := profileIndex[identity]; p != nil {
		return p.h2Priority
	}
	return chromiumBuild.MatchString(identity) && chromiumMajor(identity) > 152
}

func appleH2Priority(identity string) (string, bool) {
	if p := profileIndex[identity]; p != nil && p.appleH2Priority != "" {
		return p.appleH2Priority, true
	}
	return "", false
}

func http3Fingerprint(identity string) bool {
	if identity == "*chrome" {
		return true
	}
	p := profileIndex[identity]
	return p != nil && p.http3
}

// webkitPriority: the "priority" of a Safari 16+ or Chrome on iOS request by its
// Sec-Fetch-Dest, else "" (profiles.webkit_priority).
func webkitPriority(profile, osName string, headers headerList) string {
	p := profileIndex[profile]
	if p == nil || !(p.fetchMetadata || p.safari16) && !(osName == "ios" && strings.HasPrefix(profile, "chrome_")) {
		return ""
	}
	f, ok := headers.get("sec-fetch-dest")
	if !ok || f.remove {
		return ""
	}
	dest := strings.ToLower(strings.TrimSpace(f.value))
	for _, kv := range safariPriorityByDest {
		if kv[0] == dest {
			return kv[1]
		}
	}
	return ""
}

// ordersByHeaderSet: Safari 16 and 17 order by the set of headers.
func ordersByHeaderSet(profile string) bool {
	p := profileIndex[profile]
	return p != nil && p.safari16
}

// pickHeaderOrder: the order with exactly these (known) names, else the shortest one
// that has them all, as their order in it; nil if no order has them all.
func pickHeaderOrder(orders [][]string, names []string) []string {
	known := map[string]bool{}
	for _, o := range orders {
		for _, n := range o {
			known[n] = true
		}
	}
	have := map[string]bool{}
	for _, n := range names {
		if l := strings.ToLower(n); known[l] {
			have[l] = true
		}
	}
	var best []string
	for _, order := range orders {
		all := true
		for n := range have {
			if !contains(order, n) {
				all = false
				break
			}
		}
		if !all {
			continue
		}
		if len(order) == len(have) {
			return order
		}
		if best == nil || len(order) < len(best) {
			best = order
		}
	}
	if best == nil {
		return nil
	}
	out := []string{}
	for _, n := range best {
		if have[n] {
			out = append(out, n)
		}
	}
	return out
}

// chromiumHeaderOrder: the wire order of a Chromium request with these headers (in
// the order they were set); see CHROMIUM_SLOTTED in tamamo/profiles.py.
func chromiumHeaderOrder(major int, names []string) []string {
	var out []string
	for _, n := range names {
		if l := strings.ToLower(n); !contains(chromiumSlotted, l) {
			out = append(out, l)
		}
	}
	put := func(add []string, anchor string, after bool, fallback string) {
		for _, a := range []string{anchor, fallback} {
			if a == "" {
				continue
			}
			if i := indexOf(out, a); i >= 0 {
				if after {
					i++
				}
				out = append(out[:i], append(append([]string(nil), add...), out[i:]...)...)
				return
			}
		}
		out = append(out, add...)
	}
	switch {
	case major < 83:
		put([]string{"origin"}, "upgrade-insecure-requests", false, "user-agent")
		put([]string{"content-type"}, "user-agent", false, "")
	case major < 129:
		put([]string{"origin", "content-type"}, "user-agent", false, "")
	case major < 148:
		put([]string{"origin", "content-type"}, "upgrade-insecure-requests", false, "user-agent")
	default:
		put([]string{"content-type"}, "user-agent", false, "")
		put([]string{"origin"}, "user-agent", true, "")
	}
	put([]string{"referer"}, "accept-encoding", false, "")
	return append(append([]string{"host", "connection", "content-length", "cache-control"}, out...), "cookie")
}

func getOrHead(method string) bool {
	m := strings.ToUpper(method)
	return m == "GET" || m == "HEAD"
}

// headerSlots: the client's own header order (profiles.header_slots), nil where the
// order the headers were set is kept. names: the request's header names; dest: its
// Sec-Fetch-Dest, or nil.
func headerSlots(profile, method, osName string, names []string, dest *string) []string {
	p := profileIndex[profile]
	if p == nil {
		return nil
	}
	switch {
	case strings.HasPrefix(profile, "firefox_") || strings.HasPrefix(profile, "tor_"):
		return firefoxHeaderOrder
	case p.safari16:
		have := lowerAll(names)
		if !getOrHead(method) {
			have = append(have, "content-length")
		}
		return pickHeaderOrder(safari16HeaderOrders, have)
	case profile == "cfnetwork_ios_16_7":
		return cfnetwork16HeaderOrder
	case p.fetchMetadata || (osName == "ios" && strings.HasPrefix(profile, "chrome_")):
		macos := strings.HasPrefix(profile, "safari_") && osName == "macos"
		if getOrHead(method) {
			if containsFold(names, "cache-control") &&
				(dest == nil || strings.ToLower(strings.TrimSpace(*dest)) == "document") {
				if macos || p.reloadSiteFirst {
					return safariMacOSReloadHeaderOrder
				}
				return safariReloadHeaderOrder
			}
			return safariHeaderOrder
		}
		if macos {
			return safariMacOSBodyHeaderOrder
		}
		return safariBodyHeaderOrder
	case strings.HasPrefix(profile, "cfnetwork_"):
		return cfnetworkHeaderOrder
	}
	if p.chromiumMajor != 0 {
		return chromiumHeaderOrder(p.chromiumMajor, names)
	}
	return nil
}

// h1HeaderSlots: the HTTP/1.1 order of Safari 16 and 17 (profiles.h1_header_slots).
func h1HeaderSlots(profile, method string, names []string) []string {
	if !ordersByHeaderSet(profile) {
		return nil
	}
	have := append(lowerAll(names), "host", "connection")
	if !getOrHead(method) {
		have = append(have, "content-length")
	}
	return pickHeaderOrder(safari16H1HeaderOrders, have)
}

func lowerAll(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = strings.ToLower(n)
	}
	return out
}
