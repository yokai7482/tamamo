//go:build !windows && cgo

package native

import (
	"strings"
	"testing"
)

// Real GSSAPI without a ticket: the name is imported, and the context fails in
// gss_init_sec_context for want of credentials (KRB5CCNAME points nowhere).
func TestGSSAPIWithoutTicket(t *testing.T) {
	if !gssLoaded() {
		t.Skip("no GSSAPI library")
	}
	t.Setenv("KRB5CCNAME", "FILE:"+t.TempDir()+"/no-such-ccache")
	c, err := newNegotiateContext("proxy.example", "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	_, _, err = c.step(nil)
	if err == nil || !strings.Contains(err.Error(), "Negotiate: gss_init_sec_context: ") {
		t.Fatalf("%v", err)
	}
}

func TestGSSAPIRefusesURLCredentials(t *testing.T) {
	if _, err := newNegotiateContext("proxy.example", "user", "pass", true); err == nil ||
		!strings.Contains(err.Error(), "leave them out of the proxy URL") {
		t.Fatalf("%v", err)
	}
}
