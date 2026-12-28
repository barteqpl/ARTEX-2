package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// NewUpstreamDialer returns a dialer through the SOCKS5 proxy raw (see EnvEgressUpstream) and the proxy's host:port for
// the log. It takes only a checked "ip:port", never a name, so scope and DNS pinning stay with the caller. Addresses of
// the default-denied ranges (private, loopback, metadata) are dialled directly: a caller asks for one only when the
// scope lists it, and the proxy cannot reach it.
func NewUpstreamDialer(raw string) (func(ctx context.Context, network, addr string) (net.Conn, error), string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "socks5" || u.Hostname() == "" || u.Port() == "" || strings.Trim(u.Path, "/") != "" {
		return nil, "", errors.New("want socks5://[user:pass@]host:port") // never the value, it may hold a password
	}
	direct := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	d, err := proxy.FromURL(u, direct)
	if err != nil {
		return nil, "", err
	}
	cd := d.(proxy.ContextDialer) // documented for SOCKS5
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			// DialPinned always passes the pinned address; anything else is refused rather than resolved elsewhere.
			return nil, fmt.Errorf("egress upstream: %q is not an address", host)
		}
		if isDefaultDeniedAddr(ip) {
			return direct.DialContext(ctx, network, addr)
		}
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		return cd.DialContext(ctx, network, addr)
	}
	return dial, u.Host, nil
}
