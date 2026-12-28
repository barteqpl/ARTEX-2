package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
)

// errASMProxy marks a probe the proxy did not carry: it is unreachable, refuses the login or does not allow the target.
// That says nothing about the port, so asmClassifyDial counts the dial as not completed.
var errASMProxy = errors.New("the ASM egress proxy did not carry the probe")

type asmDial = func(ctx context.Context, network, addr string) (net.Conn, error)

// WithEgressUpstream sends the active ASM probes through dial, the dialer of the egress upstream. There is no fallback to a
// direct connection.
func WithEgressUpstream(dial asmDial) Option {
	return func(s *Server) { s.asmDial = asmThroughProxy(dial) }
}

// asmThroughProxy gives the errors of dial the classes of a port scan.
func asmThroughProxy(dial asmDial) asmDial {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		var op *net.OpError
		if !errors.As(err, &op) || op.Op != "socks connect" { // connected, or a direct dial
			return c, err
		}
		// The library reports the proxy's answer about the target only as this text.
		cause := op.Err
		answer, answered := strings.CutPrefix(cause.Error(), "unknown error ")
		var ne net.Error
		switch {
		case answer == "connection refused":
			return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ECONNREFUSED}
		case answered && answer != "connection not allowed by ruleset":
			return nil, err
		case errors.As(cause, &ne) && ne.Timeout() && !(errors.As(cause, &op) && op.Op == "dial"):
			return nil, err // connected to the proxy, no answer in time: the target is silent
		}
		return nil, fmt.Errorf("%w: %v", errASMProxy, err) // %v: a refused proxy must not look like a refused port
	}
}
