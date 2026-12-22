// Lightweight rootless audit probe for round-20261222 (auditor F).
// It calls the production validators and records their actual decisions.
// It performs no network access, no root operation and no write outside /tmp.
package main

import (
	"fmt"
	"os"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/clientprobe"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/release"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

func report(name, input string, err error, wantErr bool) {
	gotErr := err != nil
	verdict := "OK"
	if gotErr != wantErr {
		verdict = "MISMATCH"
	}
	fmt.Printf("[%s] %-42q wantErr=%-5v gotErr=%-5v err=%v\n", verdict, name, wantErr, gotErr, err)
}

func main() {
	fail := false

	// A. XHTTP path validator: only whitespace/control characters are refused.
	// Nginx directive characters must be rejected before reaching `location %s`.
	badPaths := []string{
		"/x;}",
		"/x}#",
		"/..%2f",
		"/x$evil",
	}
	for _, p := range badPaths {
		err := xraycfg.ValidateXHTTPPath(p)
		report("ValidateXHTTPPath", p, err, false) // false => current code accepts it (finding)
		if err == nil {
			fail = true // accepted, as expected for this finding
		}
	}

	// B. gRPC service name validator alphabet (control).
	report("ValidateGRPCServiceName", "foo;bar", xraycfg.ValidateGRPCServiceName("foo;bar"), true)
	report("ValidateGRPCServiceName", "good_name-1", xraycfg.ValidateGRPCServiceName("good_name-1"), false)

	// C. Manifest URL policy: HTTPS required; plain HTTP loopback only; embedded credentials refused.
	report("ValidateManifestURL https", "https://example.com/manifest.json", release.ValidateManifestURL("https://example.com/manifest.json"), false)
	report("ValidateManifestURL http non-loopback", "http://203.0.113.9/manifest.json", release.ValidateManifestURL("http://203.0.113.9/manifest.json"), true)
	report("ValidateManifestURL http loopback", "http://127.0.0.1/manifest.json", release.ValidateManifestURL("http://127.0.0.1/manifest.json"), false)
	report("ValidateManifestURL embedded creds", "https://user:pass@example.com/manifest.json", release.ValidateManifestURL("https://user:pass@example.com/manifest.json"), true)
	report("ValidateManifestURL ftp", "ftp://example.com/m", release.ValidateManifestURL("ftp://example.com/m"), true)

	// D. Share-URI import: fields are projected without character sanitization.
	link, err := clientprobe.ParseShareURI("vless://11111111-1111-1111-1111-111111111111@127.0.0.1:443?sni=example.com&pbk=abc&type=ws&path=/..;x&security=reality")
	if err != nil {
		fmt.Println("[FAIL] ParseShareURI:", err)
		os.Exit(1)
	}
	fmt.Printf("[INFO] ParseShareURI accepted path=%q network=%q security=%q\n", link.Path, link.Network, link.Security)

	// D2. UUID shape is not checked at import (any userinfo token accepted).
	if l2, err := clientprobe.ParseShareURI("vless://not-a-uuid@127.0.0.1:443?sni=h&pbk=p&security=reality"); err == nil {
		fmt.Printf("[INFO] ParseShareURI accepted non-RFC4122 UUID (uuid=%q)\n", l2.UUID)
	}

	fmt.Println("probe-done, accepted-bad-paths=", fail)
}
