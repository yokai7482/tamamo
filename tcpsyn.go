package tamamo

import (
	"runtime"
	"strings"
)

// synOSes: the OS names of WithTCPSyn (tamamo/__init__.py _SYN_OSES).
var synOSes = []string{"android", "ios", "linux", "macos", "windows"}

// synProxyMessage: the words of native/tcpsyn.go errSynProxy.
const synProxyMessage = "tcp_syn: the target sees the SYN of the proxy, not this host's; tcp_syn needs a direct connection"

// tcpSynTarget is _tcpSyn: the OS of WithTCPSyn ("" for none: option is nil, WithTCPSyn
// was not given). hasProfile: the session has a profile (not a JA3 session); os: the
// profile's OS.
func tcpSynTarget(option *string, hasProfile bool, os string) (string, error) {
	if option == nil {
		return "", nil
	}
	value := *option
	name := strings.ToLower(strings.TrimSpace(value))
	if name != "profile" && !contains(synOSes, name) {
		return "", configError("tcp_syn must be 'profile', one of %s, or None; got %q", strings.Join(synOSes, ", "), value)
	}
	if runtime.GOOS != "windows" {
		return "", configError("tcp_syn works on Windows only (through the WinDivert driver); " +
			"on this OS the SYN is the kernel's, see docs/tcp-syn.md")
	}
	if name != "profile" {
		return name, nil
	}
	if !hasProfile {
		return "", configError("tcp_syn='profile' needs a client_identifier; with ja3_string name the OS, " +
			"e.g. tcp_syn='windows'")
	}
	return os, nil
}

// checkSynRoute: a route through a proxy cannot carry a tcp_syn session's requests.
func (s *Session) checkSynRoute(route string) *Error {
	if s.tcpSyn != "" && route != "" {
		return configError("%s", synProxyMessage)
	}
	return nil
}
