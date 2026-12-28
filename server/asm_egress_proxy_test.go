package server

import (
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/sandbox"
)

// asmTestSOCKS5 is a SOCKS5 server with the login scan/s3cret. It answers a CONNECT for 192.0.2.10:25 with reply after
// delay and then sends a banner.
func asmTestSOCKS5(t *testing.T, reply byte, delay time.Duration) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				read := func(n int) string { b := make([]byte, n); io.ReadFull(c, b); return string(b) }
				read(int(read(2)[1])) // the offered login methods
				c.Write([]byte{5, 2})
				if read(13) != "\x01\x04scan\x06s3cret" {
					c.Write([]byte{1, 1})
					return
				}
				c.Write([]byte{1, 0})
				if read(10) != "\x05\x01\x00\x01\xc0\x00\x02\x0a\x00\x19" {
					return
				}
				time.Sleep(delay)
				c.Write([]byte{5, reply, 0, 1, 0, 0, 0, 0, 0, 0})
				io.WriteString(c, "220 ready")
				time.Sleep(100 * time.Millisecond)
			}()
		}
	}()
	return ln.Addr().String()
}

func asmProxyDial(t *testing.T, v string) asmDial {
	t.Helper()
	dial, _, err := sandbox.NewUpstreamDialer(v)
	if err != nil {
		t.Fatalf("no dialer: %v", err)
	}
	return asmThroughProxy(dial)
}

// The class decides what a port scan stores, so a failure of the proxy must never look like an answer about the port. The
// answers are told apart by the texts of golang.org/x/net; this test fails if they change.
func TestASMEgressProxyDialClasses(t *testing.T) {
	const login = "socks5://scan:s3cret@"
	for name, c := range map[string]struct {
		proxy string
		want  asmDialClass
	}{
		"open":               {login + asmTestSOCKS5(t, 0, 0), asmDialOpen},
		"port refused":       {login + asmTestSOCKS5(t, 5, 0), asmDialRefused},
		"host unreachable":   {login + asmTestSOCKS5(t, 4, 0), asmDialOther},
		"no answer in time":  {login + asmTestSOCKS5(t, 0, time.Second), asmDialTimeout},
		"target not allowed": {login + asmTestSOCKS5(t, 2, 0), asmDialCut},
		"wrong password":     {"socks5://scan:s3cre7@" + asmTestSOCKS5(t, 0, 0), asmDialCut},
		"proxy refuses":      {login + "127.0.0.1:1", asmDialCut},
	} {
		s := &Server{}
		dial, _, err := sandbox.NewUpstreamDialer(c.proxy)
		if err != nil {
			t.Fatal(err)
		}
		WithEgressUpstream(dial)(s)
		conn, err := s.asmRT().dialTCP(t.Context(), "192.0.2.10:25", 400*time.Millisecond)
		if got := asmClassifyDial(err, nil); got != c.want || (got == asmDialCut) != errors.Is(err, errASMProxy) {
			t.Errorf("%s: class %d, want %d (%v)", name, got, c.want, err)
		}
		if err != nil && strings.Contains(err.Error(), "s3cre") {
			t.Errorf("%s: the error shows the password: %v", name, err)
		}
		if conn != nil {
			if b, _ := io.ReadAll(conn); string(b) != "220 ready" {
				t.Errorf("%s: banner %q", name, b)
			}
			conn.Close()
		}
	}
}

// A dead proxy ends the scan of the host as partial, and the ports known from an earlier scan stay.
func TestASMPortScanKeepsKnownPortsWhenTheProxyFails(t *testing.T) {
	a := newASMActive(t, asmFilterLimits)
	a.record("www.asm-t.example")
	a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	t.Setenv("ARTEX_ASM_FILTERED_PROBE", "0") // a full scan drops every known port that did not answer
	a.s.asmRT().dial = asmProxyDial(t, "socks5://127.0.0.1:1")
	out := a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	if out["stopped_early"] != asmStopProxy || out["complete"] != false || out["scanned"] != float64(0) {
		t.Fatalf("scan: %v", out)
	}
	if got := a.openPorts("www.asm-t.example"); !slices.Equal(got, []int{22, 80, 443}) {
		t.Fatalf("known ports: %v", got)
	}
	if e := a.covEntry(a.run, asm.CheckPortScan, "www.asm-t.example"); asmCovStr(e) != "partial/EGRESS_PROXY" {
		t.Fatalf("coverage %+v", e)
	}
}
