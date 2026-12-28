package asm

import (
	"encoding/json"
	"strings"
	"testing"
)

// Seed_ips.
func TestScopeSeedIPs(t *testing.T) {
	base := "owned_cidrs: [203.0.113.0/24]\nexclusions:\n  ips: [203.0.113.9]\n"
	s, err := ParseScope([]byte(base+"seed_ips: [203.0.113.5, ' 203.0.113.6 ', 203.0.113.5]\n"), ScopeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.SeedIPs) != 2 || s.SeedIPs[0].String() != "203.0.113.5" || s.SeedIPs[1].String() != "203.0.113.6" {
		t.Fatalf("seed ips = %v", s.SeedIPs)
	}
	for _, bad := range []string{"198.51.100.1", "203.0.113.9", "10.0.0.1", "127.0.0.1", "not-an-ip"} {
		if _, err := ParseScope([]byte(base+"seed_ips: ["+bad+"]\n"), ScopeOptions{}); err == nil || !strings.Contains(err.Error(), "seed_ips") {
			t.Errorf("%s accepted: %v", bad, err)
		}
	}

	// The stored form round-trips, and a scope without seed_ips keeps its stored form (no seed_ips key).
	js, err := s.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	s2, err := ParseScope(js, ScopeOptions{})
	if err != nil || len(s2.SeedIPs) != 2 {
		t.Fatalf("round trip: %v %v", s2, err)
	}
	plain, _ := ParseScope([]byte(base), ScopeOptions{})
	pj, _ := plain.CanonicalJSON()
	var m map[string]any
	_ = json.Unmarshal(pj, &m)
	if _, ok := m["seed_ips"]; ok {
		t.Fatalf("seed_ips written for a scope without it: %s", pj)
	}

	// A seed address needs owned_cidrs.
	if _, err := ParseScope([]byte("seed_ips: [203.0.113.5]\n"), ScopeOptions{}); err == nil {
		t.Fatal("seed_ips outside owned_cidrs accepted")
	}

	// Every seed address becomes one dns_resolve item whose target is the address.
	var got []string
	for _, it := range SeedDiscovery(s) {
		if it.Kind == WorkDNSResolve {
			got = append(got, it.Target)
		}
	}
	if strings.Join(got, ",") != "203.0.113.5,203.0.113.6" {
		t.Fatalf("dns_resolve items = %v", got)
	}
	if _, ok := normalizeWorkTarget(WorkDNSResolve, "203.0.113.5"); !ok {
		t.Fatal("dns_resolve refuses an address")
	}
	for _, k := range []WorkKind{WorkSeedDomain, WorkCTNames} {
		if _, ok := normalizeWorkTarget(k, "203.0.113.5"); ok {
			t.Fatalf("%s accepts an address", k)
		}
	}
}
