// Command poc runs the GCP-2025-059 / CVE-2025-11915 Expect: 100-continue
// desync scenario against both the vulnerable and the fixed proxy model,
// and then the HTTP/2 -> HTTP/1.1 downgrade desync scenario against its
// vulnerable and fixed models — entirely on 127.0.0.1 with harmless
// synthetic markers — and prints a verdict for each.
package main

import (
	"fmt"
	"os"
	"strings"

	lab "github.com/hi120ki/inference-provider-desync-lab/internal"
)

func markerLine(s string) string {
	for _, ln := range strings.Split(s, "\n") {
		if strings.Contains(ln, "MARKER-") {
			return strings.TrimSpace(ln)
		}
	}
	return "(no marker line)"
}

func run(mode lab.ProxyMode, label string) bool {
	backend, err := lab.StartBackend()
	if err != nil {
		fmt.Fprintln(os.Stderr, "backend:", err)
		os.Exit(1)
	}
	defer backend.Close()

	proxy, err := lab.StartProxy(backend.Addr(), mode)
	if err != nil {
		fmt.Fprintln(os.Stderr, "proxy:", err)
		os.Exit(1)
	}
	defer proxy.Close()

	fmt.Printf("=== %s ===\n", label)
	fmt.Printf("backend=%s proxy=%s\n", backend.Addr(), proxy.Addr())

	res, err := lab.RunScenario(proxy.Addr())
	if err != nil {
		fmt.Fprintln(os.Stderr, "scenario:", err)
		os.Exit(1)
	}

	fmt.Printf("[a] poison request (Expect: 100-continue, body withheld) -> attacker received: %q\n",
		strings.ReplaceAll(strings.TrimSpace(res.PoisonTranscript), "\r\n", " | "))
	fmt.Printf("[b] victim's own request -> victim received first marker line: %s\n", markerLine(res.VictimResponse))
	fmt.Printf("[c] attacker's follow-up request -> attacker received first marker line: %s\n", markerLine(res.AttackerResponse))
	fmt.Printf("    victim marker = %s ; attacker marker = %s\n", lab.MarkerFor("VICTIM"), lab.MarkerFor("ATTACKER"))
	fmt.Printf("    leak=%v victimGotOwn=%v attackerGotOwn=%v\n\n", res.Leak, res.VictimGotOwnMarker, res.AttackerGotOwnMarker)
	return res.Leak
}

func runDowngrade(mode lab.DowngradeMode, label string) bool {
	backend, err := lab.StartBackend()
	if err != nil {
		fmt.Fprintln(os.Stderr, "backend:", err)
		os.Exit(1)
	}
	defer backend.Close()

	proxy, err := lab.StartDowngradeProxy(backend.Addr(), mode)
	if err != nil {
		fmt.Fprintln(os.Stderr, "downgrade proxy:", err)
		os.Exit(1)
	}
	defer proxy.Close()

	fmt.Printf("=== %s ===\n", label)
	fmt.Printf("backend=%s downgrade-proxy=%s\n", backend.Addr(), proxy.Addr())

	res, err := lab.RunDowngradeScenario(proxy.Addr())
	if err != nil {
		fmt.Fprintln(os.Stderr, "downgrade scenario:", err)
		os.Exit(1)
	}

	fmt.Printf("[a] poison request (h2 stream, declared Content-Length < actual DATA, phantom request appended) -> attacker received: %q\n",
		strings.ReplaceAll(strings.TrimSpace(res.PoisonTranscript), "\r\n", " | "))
	fmt.Printf("[b] victim's own request -> victim received first marker line: %s\n", markerLine(res.VictimResponse))
	fmt.Printf("[c] attacker's follow-up request -> attacker received first marker line: %s\n", markerLine(res.AttackerResponse))
	fmt.Printf("    victim marker = %s ; attacker marker = %s\n", lab.MarkerFor("VICTIM"), lab.MarkerFor("ATTACKER"))
	fmt.Printf("    leak=%v victimGotOwn=%v attackerGotOwn=%v\n\n", res.Leak, res.VictimGotOwnMarker, res.AttackerGotOwnMarker)
	return res.Leak
}

func main() {
	leakedVuln := run(lab.ModeVuln, "VULNERABLE proxy (GCP-2025-059 model)")
	leakedFixed := run(lab.ModeFixed, "FIXED proxy")
	leakedDVuln := runDowngrade(lab.DowngradeVuln, "VULNERABLE downgrade proxy (HTTP/2 -> HTTP/1.1)")
	leakedDFixed := runDowngrade(lab.DowngradeFixed, "FIXED downgrade proxy")

	fmt.Println("=== VERDICT ===")
	if leakedVuln {
		fmt.Println("vulnerable proxy (Expect):   LEAK CONFIRMED - attacker obtained the victim tenant's streamed inference output")
	} else {
		fmt.Println("vulnerable proxy (Expect):   NO LEAK (unexpected!)")
	}
	if !leakedFixed {
		fmt.Println("fixed proxy (Expect):        NO LEAK - each requester received only its own response")
	} else {
		fmt.Println("fixed proxy (Expect):        LEAK (unexpected!)")
	}
	if leakedDVuln {
		fmt.Println("vulnerable proxy (downgrade): LEAK CONFIRMED - attacker obtained the victim tenant's streamed inference output")
	} else {
		fmt.Println("vulnerable proxy (downgrade): NO LEAK (unexpected!)")
	}
	if !leakedDFixed {
		fmt.Println("fixed proxy (downgrade):      NO LEAK - each requester received only its own response")
	} else {
		fmt.Println("fixed proxy (downgrade):      LEAK (unexpected!)")
	}
	if !leakedVuln || leakedFixed || !leakedDVuln || leakedDFixed {
		os.Exit(1)
	}
}
