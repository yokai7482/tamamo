//go:build !windows

package native

import (
	"context"
	"syscall"
)

// newTcpSyn: tcp_syn needs a packet filter driver, which tamamo uses on Windows only.
func newTcpSyn(t synTarget) (*tcpSyn, error) {
	return nil, synErrorf("only on Windows (WinDivert); on this OS the SYN is the kernel's, see docs/tcp-syn.md")
}

func (s *tcpSyn) control(ctx context.Context, network, address string, c syscall.RawConn) error {
	return synErrorf("only on Windows")
}
