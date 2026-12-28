package sandbox

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"testing"
)

// fakeSOCKS5 accepts one user/password, answers every CONNECT with success and then writes "via:<ip>:<port>" so the
// client sees which target the upstream was asked for. Synthetic data only.
func fakeSOCKS5(t *testing.T, user, pass string) (addr string, asked chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	asked = make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				h := make([]byte, 2)
				if _, err := io.ReadFull(r, h); err != nil {
					return
				}
				if _, err := io.ReadFull(r, make([]byte, h[1])); err != nil {
					return
				}
				c.Write([]byte{5, 2})
				v := make([]byte, 2)
				io.ReadFull(r, v)
				u := make([]byte, v[1])
				io.ReadFull(r, u)
				pl, _ := r.ReadByte()
				p := make([]byte, pl)
				io.ReadFull(r, p)
				if string(u) != user || string(p) != pass {
					c.Write([]byte{1, 1})
					return
				}
				c.Write([]byte{1, 0})
				req := make([]byte, 4)
				io.ReadFull(r, req)
				if req[3] != 1 { // only IPv4 addresses: the dialer never sends a name
					c.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				ip := make([]byte, 4)
				io.ReadFull(r, ip)
				pb := make([]byte, 2)
				io.ReadFull(r, pb)
				target := net.JoinHostPort(net.IP(ip).String(), strconv.Itoa(int(binary.BigEndian.Uint16(pb))))
				asked <- target
				c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				c.Write([]byte("via:" + target))
			}(c)
		}
	}()
	return ln.Addr().String(), asked
}

func TestEgressUpstreamDialer(t *testing.T) {
	up, asked := fakeSOCKS5(t, "asm", "s3cret")
	dial, where, err := NewUpstreamDialer("socks5://asm:s3cret@" + up)
	if err != nil || where != up {
		t.Fatalf("dialer: %v %q", err, where)
	}

	// A public target goes through the upstream, as an address.
	c, err := dial(context.Background(), "tcp", "192.0.2.10:443")
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, _ := c.Read(buf)
	c.Close()
	if got := string(buf[:n]); got != "via:192.0.2.10:443" || <-asked != "192.0.2.10:443" {
		t.Fatalf("public target: %q", got)
	}

	// A private target (in scope, or the policy would have refused it) is dialled directly.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			c.Write([]byte("direct"))
			c.Close()
		}
	}()
	c, err = dial(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	n, _ = c.Read(buf)
	c.Close()
	if string(buf[:n]) != "direct" || len(asked) != 0 {
		t.Fatalf("private target: %q, upstream asked %d", buf[:n], len(asked))
	}

	// A name is never handed to the upstream.
	if _, err := dial(context.Background(), "tcp", "example.test:443"); err == nil {
		t.Fatal("a name was dialled")
	}

	// Wrong credentials fail; malformed settings are refused.
	bad, _, _ := NewUpstreamDialer("socks5://asm:wrong@" + up)
	if _, err := bad(context.Background(), "tcp", "192.0.2.10:443"); err == nil {
		t.Fatal("wrong password accepted")
	}
	for _, raw := range []string{"", "http://h:1", "socks5://h", "socks5://:1080", "socks5://h:1080/x"} {
		if _, _, err := NewUpstreamDialer(raw); err == nil {
			t.Errorf("%q accepted", raw)
		}
	}
}

// The policy dials through the dialer it is given, with the pinned address (no name reaches it).
func TestEgressPolicyUsesUpstreamDialer(t *testing.T) {
	up, asked := fakeSOCKS5(t, "u", "p")
	dial, _, err := NewUpstreamDialer("socks5://u:p@" + up)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := NewEgressPolicy("t", nil, []string{"192.0.2.0/24"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Dialer = dial
	c, addr, err := pol.DialPinned(context.Background(), "192.0.2.20", 8443, "socks5")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if addr.String() != "192.0.2.20" || <-asked != "192.0.2.20:8443" {
		t.Fatalf("pinned %s", addr)
	}
}
