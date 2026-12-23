package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/netcfg"
)

func TestNetPublicCommandJSONAndText(t *testing.T) {
	original := netPublicProbe
	defer func() { netPublicProbe = original }()
	netPublicProbe = func(context.Context) netcfg.PublicNetworkCapabilities {
		return netcfg.PublicNetworkCapabilities{
			SchemaVersion: 1,
			NetworkMode:   "dual",
			IPv4Address:   "203.0.113.5",
			IPv6Address:   "2001:db8::5",
		}
	}

	run := func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := Run(context.Background(), append([]string{"--lang", "en", "net", "public"}, args...), Options{
			In: strings.NewReader(""), Out: &out, Err: &errOut,
		})
		return code, out.String(), errOut.String()
	}

	code, out, errOut := run("--json")
	if code != 0 {
		t.Fatalf("json code=%d err=%s", code, errOut)
	}
	var payload netcfg.PublicNetworkCapabilities
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("json decode: %v (%s)", err, out)
	}
	if payload.NetworkMode != "dual" || payload.IPv4Address != "203.0.113.5" || payload.IPv6Address != "2001:db8::5" {
		t.Fatalf("payload = %+v", payload)
	}

	code, out, errOut = run()
	if code != 0 {
		t.Fatalf("text code=%d err=%s", code, errOut)
	}
	if out != "networkMode=dual publicIPv4=203.0.113.5 publicIPv6=2001:db8::5\n" {
		t.Fatalf("text output = %q", out)
	}

	code, _, _ = run("--bogus")
	if code != 2 {
		t.Fatalf("unknown flag code=%d, want 2", code)
	}
}
