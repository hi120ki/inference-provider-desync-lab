package lab

import "testing"

// TestVulnProxyLeaksVictimResponse asserts that against the vulnerable
// proxy, the GCP-2025-059 desync reproduces: the attacker's follow-up
// request is answered with the victim tenant's streamed output.
func TestVulnProxyLeaksVictimResponse(t *testing.T) {
	backend, err := StartBackend()
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()

	proxy, err := StartProxy(backend.Addr(), ModeVuln)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	res, err := RunScenario(proxy.Addr())
	if err != nil {
		t.Fatal(err)
	}

	if !res.Leak {
		t.Fatalf("expected leak against vulnerable proxy, but attacker did not receive victim marker %q\nattacker response:\n%s", MarkerFor("VICTIM"), res.AttackerResponse)
	}
	if res.VictimGotOwnMarker {
		t.Fatalf("victim unexpectedly received its own response against vulnerable proxy (no desync?)\nvictim response:\n%s", res.VictimResponse)
	}
	t.Logf("LEAK CONFIRMED: attacker received victim marker %q", MarkerFor("VICTIM"))
}

// TestFixedProxyDoesNotLeak asserts that the fixed proxy defeats the same
// attack sequence: every requester receives exactly its own response.
func TestFixedProxyDoesNotLeak(t *testing.T) {
	backend, err := StartBackend()
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()

	proxy, err := StartProxy(backend.Addr(), ModeFixed)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	res, err := RunScenario(proxy.Addr())
	if err != nil {
		t.Fatal(err)
	}

	if res.Leak {
		t.Fatalf("leak against FIXED proxy: attacker received victim marker %q\nattacker response:\n%s", MarkerFor("VICTIM"), res.AttackerResponse)
	}
	if !res.VictimGotOwnMarker {
		t.Fatalf("victim did not receive its own marker against fixed proxy\nvictim response:\n%s", res.VictimResponse)
	}
	if !res.AttackerGotOwnMarker {
		t.Fatalf("attacker did not receive its own marker against fixed proxy\nattacker response:\n%s", res.AttackerResponse)
	}
	t.Logf("NO LEAK: fixed proxy delivered each response to its own requester")
}
