package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// An address in seed_ips (no name points at it) goes through the production pipeline with the
// LLM disabled: it is recorded as an owned asset by its address, it gets the host scan and the service probes, and the
// run is complete (no executor or coverage error). Synthetic data only (asm-t.example, 203.0.113.0/24).
func TestASMSeedIPsRecordedScannedAndComplete(t *testing.T) {
	const seed = "203.0.113.20"
	scope := `{"seed_domains":["asm-t.example"],"seed_ips":["` + seed + `"],"owned_cidrs":["203.0.113.0/24"],"owned_asns":["AS64500"],"exclusions":{"domains":["secret.asm-t.example"],"ips":["203.0.113.99"]}}`
	f := newRunFixture(t, func(in *db.ASMScheduleInput) {
		in.Limits = json.RawMessage(`{"user_agent":"` + asmActiveUA + `","top_ports":5}`)
		in.Scope = json.RawMessage(scope)
	})
	f.look.ct = []string{"www.asm-t.example"}
	nf := &asmNetFix{routes: map[string]string{}}
	web := &asmWeb{clock: f.clock}
	plain := httptest.NewServer(web)
	t.Cleanup(plain.Close)
	ssh := asmBannerServer(t, "SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n")
	nf.route("203.0.113.10:80", plain)
	nf.route(seed+":80", plain)
	nf.route(seed+":22", ssh)
	rt := f.s.asmRT()
	rt.dial = nf.dial
	rt.bannerTimeout = 300 * time.Millisecond
	rt.connectTimeout = time.Second
	f.noLLM()

	run := f.mustRun(ASMRunRequest{})
	if run.Status != db.ASMRunComplete || !run.Complete || run.StopReason != "" {
		t.Fatalf("run: %+v counters %s", run, run.Counters)
	}
	a, ok := f.assetOf(run, seed)
	if !ok || a.Ownership != asm.OwnershipOwned || a.ThirdParty {
		t.Fatalf("seed address asset: %+v %v (hosts %v)", a, ok, e2eHosts(f, run))
	}
	if ports := e2ePorts(f, run, seed); len(ports) == 0 {
		t.Fatalf("no open port recorded for the seed address: %+v", a)
	}
	var scanned, resolved bool
	for k := range f.covMap(run.ID) {
		scanned = scanned || strings.HasPrefix(k, asm.CheckPortScan+" ") && strings.Contains(k, seed)
		resolved = resolved || strings.HasPrefix(k, asm.CheckDNS+" ") && strings.Contains(k, seed)
	}
	if !scanned || !resolved {
		t.Fatalf("coverage of the seed address: port_scan %v dns %v: %v", scanned, resolved, f.covMap(run.ID))
	}
	if !strings.Contains(strings.Join(e2eObservations(f, run.ID), "\n"), " port_open "+seed+" ") {
		t.Fatalf("no durable port_open observation for the seed address:\n%s", strings.Join(e2eObservations(f, run.ID), "\n"))
	}
	// Only owned, non-excluded addresses were dialled: www's address and the seed address.
	for _, d := range nf.addrs() {
		if !strings.HasPrefix(d, "203.0.113.10:") && !strings.HasPrefix(d, seed+":") {
			t.Fatalf("out-of-scope dial %s (all: %v)", d, nf.addrs())
		}
	}
}
