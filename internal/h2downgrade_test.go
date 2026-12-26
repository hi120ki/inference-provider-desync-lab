package lab

import "testing"

// TestVulnDowngradeLeaksVictimResponse asserts that against the
// vulnerable HTTP/2 -> HTTP/1.1 downgrade proxy, the framing
// disagreement at the translation boundary reproduces the desync: the
// attacker's follow-up request is answered with the victim tenant's
// streamed output.
func TestVulnDowngradeLeaksVictimResponse(t *testing.T) {
	backend, err := StartBackend()
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()

	proxy, err := StartDowngradeProxy(backend.Addr(), DowngradeVuln)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	res, err := RunDowngradeScenario(proxy.Addr())
	if err != nil {
		t.Fatal(err)
	}

	if !res.Leak {
		t.Fatalf("expected leak against vulnerable downgrade proxy, but attacker did not receive victim marker %q\nattacker response:\n%s", MarkerFor("VICTIM"), res.AttackerResponse)
	}
	if res.VictimGotOwnMarker {
		t.Fatalf("victim unexpectedly received its own response against vulnerable downgrade proxy (no desync?)\nvictim response:\n%s", res.VictimResponse)
	}
	t.Logf("LEAK CONFIRMED (downgrade): attacker received victim marker %q", MarkerFor("VICTIM"))
}

// TestFixedDowngradeDoesNotLeak asserts that the fixed downgrade proxy
// (framing verified and recomputed at the boundary) defeats the same
// attack sequence: every requester receives exactly its own response.
func TestFixedDowngradeDoesNotLeak(t *testing.T) {
	backend, err := StartBackend()
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()

	proxy, err := StartDowngradeProxy(backend.Addr(), DowngradeFixed)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	res, err := RunDowngradeScenario(proxy.Addr())
	if err != nil {
		t.Fatal(err)
	}

	if res.Leak {
		t.Fatalf("leak against FIXED downgrade proxy: attacker received victim marker %q\nattacker response:\n%s", MarkerFor("VICTIM"), res.AttackerResponse)
	}
	if !res.VictimGotOwnMarker {
		t.Fatalf("victim did not receive its own marker against fixed downgrade proxy\nvictim response:\n%s", res.VictimResponse)
	}
	if !res.AttackerGotOwnMarker {
		t.Fatalf("attacker did not receive its own marker against fixed downgrade proxy\nattacker response:\n%s", res.AttackerResponse)
	}
	t.Logf("NO LEAK (downgrade): fixed proxy delivered each response to its own requester")
}
