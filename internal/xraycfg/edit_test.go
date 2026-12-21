package xraycfg

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func editBase(t *testing.T) []byte {
	t.Helper()
	stubCanBind(t, func(string, int) bool { return true })
	g, err := Generate(Spec{Mode: ModeReality, Domain: "example.com", Transport: TransportWS})
	if err != nil {
		t.Fatal(err)
	}
	return g.Config
}

func TestEditPortPreservesExistingNonLoopbackListenAuthorization(t *testing.T) {
	stubCanBind(t, func(string, int) bool { return true })
	g, err := Generate(Spec{
		Mode: ModeNone, Transport: TransportWS, Listen: "0.0.0.0", Port: 18087,
		AllowNonLoopback: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	edited, _, err := EditRuntime(g.Config, EditDefaults{Mode: ModeNone}, EditRequest{Port: 18088})
	if err != nil {
		t.Fatalf("port-only edit must preserve an already authorized wildcard listener: %v", err)
	}
	in := editInbounds(t, edited.Config)[0]
	if got := asString(in["listen"]); got != "0.0.0.0" {
		t.Fatalf("listen=%q, want preserved 0.0.0.0", got)
	}
	if got := asInt(in["port"]); got != 18088 {
		t.Fatalf("port=%d, want 18088", got)
	}
}

func TestEditExplicitNonLoopbackListenStillNeedsConfirmation(t *testing.T) {
	stubCanBind(t, func(string, int) bool { return true })
	g, err := Generate(Spec{Mode: ModeNone, Transport: TransportWS, Port: 18087})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := EditRuntime(g.Config, EditDefaults{Mode: ModeNone}, EditRequest{Listen: "0.0.0.0"}); err == nil {
		t.Fatal("changing a loopback listener to non-loopback without confirmation must fail")
	}
	edited, _, err := EditRuntime(g.Config, EditDefaults{Mode: ModeNone}, EditRequest{Listen: "0.0.0.0", AllowNonLoopback: true})
	if err != nil {
		t.Fatalf("explicitly authorized listener edit failed: %v", err)
	}
	if got := asString(editInbounds(t, edited.Config)[0]["listen"]); got != "0.0.0.0" {
		t.Fatalf("listen=%q, want 0.0.0.0", got)
	}
}

func editInbounds(t *testing.T, raw []byte) []map[string]any {
	t.Helper()
	root, err := parseRuntime(raw)
	if err != nil {
		t.Fatal(err)
	}
	out := []map[string]any{}
	for _, in := range asSlice(root["inbounds"]) {
		out = append(out, asMap(in))
	}
	return out
}

func directTLSBase(t *testing.T) []byte {
	t.Helper()
	return []byte(`{
  "log": {"loglevel": "warning"},
  "inbounds": [
    {
      "tag": "vless-ws-tls",
      "listen": "0.0.0.0",
      "port": 443,
      "protocol": "vless",
      "settings": {"clients": [{"id": "7a4ab30c-b199-4840-a31e-316f4f73a72b"}], "decryption": "none"},
      "streamSettings": {
        "network": "ws",
        "security": "tls",
        "tlsSettings": {
          "serverName": "example.com",
          "certificates": [{"certificateFile": "/etc/idleleo/cert/xray.crt", "keyFile": "/etc/idleleo/cert/xray.key"}]
        },
        "wsSettings": {"path": "/e2e"}
      }
    }
  ],
  "outbounds": [{"protocol": "freedom", "tag": "direct"}],
  "routing": {"rules": [{"type": "field", "domain": ["keep.example"], "outboundTag": "direct"}]}
}`)
}

func directTLSPaths(t *testing.T, raw []byte) (map[string]any, map[string]any, map[string]any) {
	t.Helper()
	root, err := parseRuntime(raw)
	if err != nil {
		t.Fatal(err)
	}
	in := asMap(asSlice(root["inbounds"])[0])
	stream := asMap(in["streamSettings"])
	tls := asMap(stream["tlsSettings"])
	tls["wsSettings"] = asMap(stream["wsSettings"])
	return in, tls, root
}

func TestPatchDirectTLSRotatesOnlyThePair(t *testing.T) {
	raw := directTLSBase(t)
	patch, err := PatchDirectTLS(raw, EditRequest{
		CertFile: "/etc/idleleo/cert/new.crt", KeyFile: "/etc/idleleo/cert/new.key",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, tls, root := directTLSPaths(t, patch.Config)
	cert := asMap(asSlice(tls["certificates"])[0])
	if asString(cert["certificateFile"]) != "/etc/idleleo/cert/new.crt" ||
		asString(cert["keyFile"]) != "/etc/idleleo/cert/new.key" {
		t.Fatalf("pair not rotated: %v", cert)
	}
	if got := asString(asMap(tls["wsSettings"])["path"]); got != "/e2e" {
		t.Fatalf("ws path drifted: %q", got)
	}
	rules := asSlice(asMap(root["routing"])["rules"])
	if len(rules) != 1 {
		t.Fatalf("routing rules drifted: %v", rules)
	}
	if len(patch.Changed) != 2 || patch.Changed[0] != "cert-file" || patch.Changed[1] != "cert-key-file" {
		t.Fatalf("changed = %v", patch.Changed)
	}
}

func TestPatchDirectTLSUpdatesExistingServerName(t *testing.T) {
	raw := directTLSBase(t)
	patch, err := PatchDirectTLS(raw, EditRequest{Domain: "new.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	_, tls, _ := directTLSPaths(t, patch.Config)
	if got := asString(tls["serverName"]); got != "new.example.com" {
		t.Fatalf("serverName = %q", got)
	}
	if len(patch.Changed) != 1 || patch.Changed[0] != "domain" {
		t.Fatalf("changed = %v", patch.Changed)
	}
}

func TestPatchDirectTLSMovesListener(t *testing.T) {
	raw := directTLSBase(t)
	patch, err := PatchDirectTLS(raw, EditRequest{Listen: "127.0.0.1", Port: 8443})
	if err != nil {
		t.Fatal(err)
	}
	in, _, _ := directTLSPaths(t, patch.Config)
	if asString(in["listen"]) != "127.0.0.1" || asInt(in["port"]) != 8443 {
		t.Fatalf("listener = %v %v", in["listen"], in["port"])
	}
	if patch.Port != 8443 || patch.Listen != "127.0.0.1" {
		t.Fatalf("patch result = %+v", patch)
	}
}

func TestPatchDirectTLSNoChanges(t *testing.T) {
	raw := directTLSBase(t)
	patch, err := PatchDirectTLS(raw, EditRequest{
		Domain: "example.com", CertFile: "/etc/idleleo/cert/xray.crt",
		KeyFile: "/etc/idleleo/cert/xray.key", Listen: "0.0.0.0", Port: 443,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(patch.Changed) != 0 {
		t.Fatalf("identical values must not report changes: %v", patch.Changed)
	}
}

func TestPatchDirectTLSRejectsPartialPair(t *testing.T) {
	if _, err := PatchDirectTLS(directTLSBase(t), EditRequest{CertFile: "/etc/idleleo/cert/new.crt"}); err == nil ||
		!strings.Contains(err.Error(), "both --cert and --cert-key") {
		t.Fatalf("a lone --cert must be refused, got %v", err)
	}
}

func TestPatchDirectTLSRejectsGeneratedFields(t *testing.T) {
	_, err := PatchDirectTLS(directTLSBase(t), EditRequest{Transport: TransportWS})
	if err == nil || !strings.Contains(err.Error(), "direct TLS supports only") {
		t.Fatalf("generated-mode fields must be refused, got %v", err)
	}
}

func TestPatchDirectTLSRejectsNonTLSConfig(t *testing.T) {
	_, err := PatchDirectTLS(editBase(t), EditRequest{Domain: "example.com"})
	if err == nil || !strings.Contains(err.Error(), "no direct TLS inbound") {
		t.Fatalf("a Reality config must be refused, got %v", err)
	}
}

func TestPatchDirectTLSRejectsMultiInboundPortMove(t *testing.T) {
	raw := directTLSBase(t)
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatal(err)
	}
	inbounds := asSlice(root["inbounds"])
	second := asMap(inbounds[0])
	second["port"] = 8443
	root["inbounds"] = append(inbounds, second)
	multi, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	_, err = PatchDirectTLS(multi, EditRequest{Port: 9443})
	if err == nil || !strings.Contains(err.Error(), "exactly one") {
		t.Fatalf("multi-inbound port move must be refused, got %v", err)
	}
	if _, err := PatchDirectTLS(multi, EditRequest{CertFile: "/a.crt", KeyFile: "/a.key"}); err != nil {
		t.Fatalf("pair rotation must still support several TLS inbounds: %v", err)
	}
}

func TestEditRuntimeDirectTLSResult(t *testing.T) {
	g, res, err := EditRuntime(directTLSBase(t), EditDefaults{Mode: ModeTLSDirect},
		EditRequest{CertFile: "/etc/idleleo/cert/new.crt", KeyFile: "/etc/idleleo/cert/new.key"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Mode != ModeTLSDirect || res.Transport != TransportWS || !res.Disconnect || res.NoChanges {
		t.Fatalf("result = %+v", res)
	}
	if res.Domain != "example.com" || res.Port != 443 {
		t.Fatalf("effective values = %+v", res)
	}
	if !strings.Contains(g.ShareURI, "example.com") {
		t.Fatalf("share link not rebuilt: %q", g.ShareURI)
	}
}

func TestEditRuntimeDirectTLSNoChanges(t *testing.T) {
	raw := directTLSBase(t)
	_, res, err := EditRuntime(raw, EditDefaults{Mode: ModeTLSDirect}, EditRequest{Domain: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.NoChanges || res.Disconnect {
		t.Fatalf("identical domain must be a no-op: %+v", res)
	}
}

func TestEditUUIDKeepsEveryOtherValue(t *testing.T) {
	raw := editBase(t)
	before := editInbounds(t, raw)
	g, res, err := EditRuntime(raw, EditDefaults{Mode: ModeReality, PublicPort: 443},
		EditRequest{UUID: "11111111-2222-3333-4444-555555555555"})
	if err != nil {
		t.Fatal(err)
	}
	if res.NoChanges || !res.Disconnect {
		t.Fatalf("uuid edit must report a disconnect-prone change: %+v", res)
	}
	after := editInbounds(t, g.Config)
	if len(after) != len(before) {
		t.Fatalf("inbound count changed: %d -> %d", len(before), len(after))
	}
	for i := range before {
		if asInt(before[i]["port"]) != asInt(after[i]["port"]) {
			t.Fatalf("inbound %d port drifted: %v -> %v", i, before[i]["port"], after[i]["port"])
		}
		if asString(before[i]["listen"]) != asString(after[i]["listen"]) {
			t.Fatalf("inbound %d listen drifted", i)
		}
		bs := asMap(before[i]["streamSettings"])
		as := asMap(after[i]["streamSettings"])
		if asString(asMap(bs["realitySettings"])["privateKey"]) != asString(asMap(as["realitySettings"])["privateKey"]) {
			t.Fatalf("inbound %d reality key drifted", i)
		}
		if asString(asMap(bs["wsSettings"])["path"]) != asString(asMap(as["wsSettings"])["path"]) {
			t.Fatalf("inbound %d ws path drifted", i)
		}
	}
	client := asMap(asSlice(asMap(after[0]["settings"])["clients"])[0])
	if asString(client["id"]) != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("uuid not applied: %v", client["id"])
	}
	if !strings.Contains(g.ShareURI, "11111111-2222-3333-4444-555555555555") {
		t.Fatalf("share link not regenerated: %s", g.ShareURI)
	}
}

func TestEditPortOnlyTouchesPort(t *testing.T) {
	raw := editBase(t)
	g, res, err := EditRuntime(raw, EditDefaults{Mode: ModeReality, PublicPort: 443}, EditRequest{Port: 8080})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Disconnect {
		t.Fatalf("port edit must be marked disconnect-prone")
	}
	if got := asInt(editInbounds(t, g.Config)[0]["port"]); got != 8080 {
		t.Fatalf("port = %d, want 8080", got)
	}
	// A direct Reality install has no front: with no recorded public port the
	// listen port is also the port clients dial, so the new link must use it.
	g2, _, err := EditRuntime(raw, EditDefaults{Mode: ModeReality}, EditRequest{Port: 8080})
	if err != nil {
		t.Fatal(err)
	}
	info, err := Share(g2.Config, 0, "198.51.100.25", 0)
	if err != nil {
		t.Fatal(err)
	}
	if info.Port != 8080 {
		t.Fatalf("share port = %d, want the edited port 8080", info.Port)
	}
}

func TestEditRuntimeRejectsOccupiedNewPorts(t *testing.T) {
	raw := editBase(t)
	tests := []struct {
		name    string
		base    EditDefaults
		request EditRequest
		want    string
	}{
		{
			name:    "direct xray listener",
			base:    EditDefaults{Mode: ModeReality, PublicPort: 8443},
			request: EditRequest{Port: 18443},
			want:    "port 18443 is already in use",
		},
		{
			name:    "nginx public listener",
			base:    EditDefaults{Mode: ModeRealityNginx, PublicPort: 8443},
			request: EditRequest{PublicPort: 18443},
			want:    "public port 18443 is already in use",
		},
		{
			name:    "added transport listener",
			base:    EditDefaults{Mode: ModeReality, PublicPort: 8443},
			request: EditRequest{Transport: TransportWS, WSPort: 18443},
			want:    "ws port 18443 is already in use",
		},
		{
			name:    "direct tls listener",
			base:    EditDefaults{Mode: ModeTLSDirect},
			request: EditRequest{Port: 18443},
			want:    "port 18443 is already in use",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := raw
			switch tc.base.Mode {
			case ModeRealityNginx:
				stubCanBind(t, func(string, int) bool { return true })
				g, err := Generate(Spec{Mode: ModeRealityNginx, Transport: TransportRaw, Domain: "example.com", Port: 8443, PublicPort: 8443})
				if err != nil {
					t.Fatal(err)
				}
				raw = g.Config
			case ModeTLSDirect:
				raw = directTLSBase(t)
			}
			stubCanBind(t, func(_ string, port int) bool { return port != 18443 })
			_, _, err := EditRuntime(raw, tc.base, tc.request)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("EditRuntime error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestEditRuntimeAllowsPreservedLivePorts(t *testing.T) {
	t.Run("direct reality", func(t *testing.T) {
		raw := editBase(t)
		stubCanBind(t, func(_ string, port int) bool { return port != 443 && port != 10000 })
		if _, _, err := EditRuntime(raw, EditDefaults{Mode: ModeReality, PublicPort: 443}, EditRequest{Target: "www.example.org:443"}); err != nil {
			t.Fatalf("ports already owned by the preserved config must not be probed as new: %v", err)
		}
	})
	t.Run("listen change keeps existing transport exemptions", func(t *testing.T) {
		raw := editBase(t)
		stubCanBind(t, func(string, int) bool { return false })
		if _, _, err := EditRuntime(raw, EditDefaults{Mode: ModeReality, PublicPort: 443}, EditRequest{Listen: "127.0.0.1"}); err != nil {
			t.Fatalf("unchanged transport ports must survive a listen-address edit without self-probing: %v", err)
		}
	})
	t.Run("removed transport port can be reused", func(t *testing.T) {
		raw := editBase(t)
		stubCanBind(t, func(string, int) bool { return false })
		if _, _, err := EditRuntime(raw, EditDefaults{Mode: ModeReality, PublicPort: 443}, EditRequest{Transport: TransportGRPC, GRPCPort: 10000}); err != nil {
			t.Fatalf("a port released by removing the old WS inbound must be reusable: %v", err)
		}
	})
	t.Run("released transport port can become primary", func(t *testing.T) {
		raw := editBase(t)
		stubCanBind(t, func(string, int) bool { return false })
		if _, _, err := EditRuntime(raw, EditDefaults{Mode: ModeReality, PublicPort: 443}, EditRequest{Transport: TransportRaw, Port: 10000}); err != nil {
			t.Fatalf("a port released by removing WS must be reusable as the primary listener: %v", err)
		}
	})
	t.Run("new primary cannot collide with retained transport", func(t *testing.T) {
		raw := editBase(t)
		stubCanBind(t, func(string, int) bool { return true })
		_, _, err := EditRuntime(raw, EditDefaults{Mode: ModeReality, PublicPort: 443}, EditRequest{Port: 10000})
		if err == nil || !strings.Contains(err.Error(), "already used by another inbound") {
			t.Fatalf("retained inbound collision must still be rejected, got %v", err)
		}
	})
	t.Run("direct tls", func(t *testing.T) {
		raw := directTLSBase(t)
		stubCanBind(t, func(_ string, port int) bool { return port != 443 })
		if _, _, err := EditRuntime(raw, EditDefaults{Mode: ModeTLSDirect}, EditRequest{Domain: "example.com"}); err != nil {
			t.Fatalf("a certificate/domain-only edit must not bind-probe the live port: %v", err)
		}
	})
	t.Run("reality nginx front", func(t *testing.T) {
		stubCanBind(t, func(_ string, port int) bool { return true })
		g, err := Generate(Spec{Mode: ModeRealityNginx, Transport: TransportRaw, Domain: "example.com", Port: 8443, PublicPort: 8443})
		if err != nil {
			t.Fatal(err)
		}
		stubCanBind(t, func(_ string, port int) bool { return port != 8443 && port != realityBalanceBackendPort })
		if _, _, err := EditRuntime(g.Config, EditDefaults{Mode: ModeRealityNginx, PublicPort: 8443}, EditRequest{Target: "www.example.org:443"}); err != nil {
			t.Fatalf("the preserved Nginx and Xray listeners must not be treated as new: %v", err)
		}
	})
}

func TestEditTransportRebuildsInbounds(t *testing.T) {
	raw := editBase(t)
	g, res, err := EditRuntime(raw, EditDefaults{Mode: ModeReality, PublicPort: 443},
		EditRequest{Transport: TransportGRPC})
	if err != nil {
		t.Fatal(err)
	}
	if res.Transport != TransportGRPC || !res.Disconnect {
		t.Fatalf("transport edit result = %+v", res)
	}
	in := editInbounds(t, g.Config)
	if len(in) != 2 {
		t.Fatalf("reality+grpc must keep the raw inbound and add grpc, got %d", len(in))
	}
	if got := asString(asMap(asMap(in[1]["streamSettings"])["grpcSettings"])["serviceName"]); got == "" {
		t.Fatalf("grpc inbound lost its service name")
	}
	// The Reality identity must survive a transport change.
	oldClient := asMap(asSlice(asMap(editInbounds(t, raw)[0]["settings"])["clients"])[0])
	newClient := asMap(asSlice(asMap(in[0]["settings"])["clients"])[0])
	if asString(oldClient["id"]) != asString(newClient["id"]) {
		t.Fatalf("transport edit changed the UUID")
	}
}

func TestEditGRPCServiceNameValidation(t *testing.T) {
	for _, valid := range []string{"idleleo-grpc", "team.service_1", "a", strings.Repeat("a", 128)} {
		if err := ValidateGRPCServiceName(valid); err != nil {
			t.Errorf("valid %q rejected: %v", valid, err)
		}
	}
	for _, invalid := range []string{"", "a/b", "two words", "a?token=x", "a,b", "host:443", "服务", strings.Repeat("a", 129)} {
		if err := ValidateGRPCServiceName(invalid); err == nil {
			t.Errorf("invalid %q accepted", invalid)
		}
	}
	raw := editBase(t)
	g, _, err := EditRuntime(raw, EditDefaults{Mode: ModeReality, PublicPort: 443},
		EditRequest{Transport: TransportGRPC, GRPCServiceName: "team.grpc-v1"})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, inbound := range editInbounds(t, g.Config) {
		if got := asString(asMap(asMap(inbound["streamSettings"])["grpcSettings"])["serviceName"]); got == "team.grpc-v1" {
			found = true
		}
	}
	if !found {
		t.Fatal("valid service name was not applied to generated grpc inbound")
	}
	if _, _, err := EditRuntime(raw, EditDefaults{Mode: ModeReality, PublicPort: 443},
		EditRequest{Transport: TransportGRPC, GRPCServiceName: "bad/name"}); err == nil {
		t.Fatal("invalid grpc service name passed the edit core")
	}
}

func TestEditXHTTPPathNormalizesSlashesAndPreservesTrailingSlash(t *testing.T) {
	raw := editBase(t)
	for _, tc := range []struct{ in, want string }{
		{"custom", "/custom"},
		{"/custom/", "/custom/"},
		{"//custom//path//", "/custom/path/"},
		{"custom//path", "/custom/path"},
	} {
		g, _, err := EditRuntime(raw, EditDefaults{Mode: ModeReality, PublicPort: 443},
			EditRequest{Transport: TransportXHTTP, XHTTPPath: tc.in, XHTTPPathSet: true})
		if err != nil {
			t.Fatal(err)
		}
		var path string
		for _, inbound := range editInbounds(t, g.Config) {
			stream := asMap(inbound["streamSettings"])
			if asString(stream["network"]) != TransportXHTTP {
				continue
			}
			path = asString(asMap(stream["xhttpSettings"])["path"])
		}
		if path != tc.want {
			t.Fatalf("xhttp path %q rendered as %q, want %q", tc.in, path, tc.want)
		}
	}
}

// TestEditXHTTPPathRejectsBlankInput pins the security decision for the inputs
// where the Bash menu and the Go CLI diverged: empty and whitespace-only paths
// are refused instead of being silently ignored or rendered as "/ ".
func TestEditXHTTPPathRejectsBlankInput(t *testing.T) {
	raw := editBase(t)
	for _, in := range []string{"", " ", "   ", "\t", " /custom "} {
		_, _, err := EditRuntime(raw, EditDefaults{Mode: ModeReality, PublicPort: 443},
			EditRequest{Transport: TransportXHTTP, XHTTPPath: in, XHTTPPathSet: true})
		if err == nil {
			t.Fatalf("xhttp path %q must be rejected", in)
		}
	}
}

// D10: NBSP, ideographic space and other Unicode spaces passed the ASCII check
// and were silently trimmed or embedded into the rendered configuration.
func TestEditXHTTPPathRejectsUnicodeWhitespace(t *testing.T) {
	raw := editBase(t)
	for _, in := range []string{
		"/custom\u00a0path", // NBSP in the middle
		"\u3000/custom",     // ideographic space
		"/custom/ ",         // trailing ASCII space
		"/custom\u2003",     // em space
		"/custom\x0bpath",   // vertical tab
	} {
		if _, _, err := EditRuntime(raw, EditDefaults{Mode: ModeReality, PublicPort: 443},
			EditRequest{Transport: TransportXHTTP, XHTTPPath: in, XHTTPPathSet: true}); err == nil {
			t.Fatalf("xhttp path %q must be rejected", in)
		}
	}
}

func TestGenerateRejectsUnicodeWhitespaceXHTTPPath(t *testing.T) {
	_, err := Generate(Spec{
		Mode: ModeReality, Domain: "node.example.com",
		Transport: TransportXHTTP, Path: "/custom\u00a0path",
	})
	if err == nil || !strings.Contains(err.Error(), "xhttp path") {
		t.Fatalf("generate must reject a Unicode-whitespace xhttp path, got %v", err)
	}
}

func TestEditTargetAndServerNames(t *testing.T) {
	raw := editBase(t)
	g, _, err := EditRuntime(raw, EditDefaults{Mode: ModeReality, PublicPort: 443},
		EditRequest{Target: "www.example.org:443", ServerNames: []string{"www.example.org"}})
	if err != nil {
		t.Fatal(err)
	}
	rs := asMap(asMap(editInbounds(t, g.Config)[0]["streamSettings"])["realitySettings"])
	if asString(rs["target"]) != "www.example.org:443" {
		t.Fatalf("target = %v", rs["target"])
	}
	names := asSlice(rs["serverNames"])
	if len(names) != 1 || asString(names[0]) != "www.example.org" {
		t.Fatalf("serverNames = %v", rs["serverNames"])
	}
}

func TestEditRefusesUnknownTopLevelChanges(t *testing.T) {
	raw := editBase(t)
	root, err := parseRuntime(raw)
	if err != nil {
		t.Fatal(err)
	}
	root["custom-tag"] = "keep-me"
	patched, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := EditRuntime(patched, EditDefaults{Mode: ModeReality, PublicPort: 443},
		EditRequest{Port: 8080}); err == nil || !strings.Contains(err.Error(), "custom-tag") {
		t.Fatalf("unknown top-level field must block the edit, got %v", err)
	}
}

func TestEditRefusesMultiUserUUID(t *testing.T) {
	raw := editBase(t)
	root, _ := parseRuntime(raw)
	in := asMap(asSlice(root["inbounds"])[0])
	settings := asMap(in["settings"])
	clients := asSlice(settings["clients"])
	clone, _ := json.Marshal(clients[0])
	var second map[string]any
	if err := json.Unmarshal(clone, &second); err != nil {
		t.Fatal(err)
	}
	second["id"] = "99999999-2222-3333-4444-555555555555"
	settings["clients"] = append(clients, second)
	patched, _ := json.Marshal(root)
	if _, _, err := EditRuntime(patched, EditDefaults{Mode: ModeReality, PublicPort: 443},
		EditRequest{UUID: "11111111-2222-3333-4444-555555555555"}); err == nil {
		t.Fatalf("a single-uuid regeneration must not silently drop extra users")
	}
}

func TestEditMultiUserUUIDPointsAtUserCommand(t *testing.T) {
	raw := editBase(t)
	root, _ := parseRuntime(raw)
	in := asMap(asSlice(root["inbounds"])[0])
	settings := asMap(in["settings"])
	clients := asSlice(settings["clients"])
	primaryEmail := asString(asMap(clients[0])["email"])
	clone, _ := json.Marshal(clients[0])
	var second map[string]any
	if err := json.Unmarshal(clone, &second); err != nil {
		t.Fatal(err)
	}
	second["id"] = "99999999-2222-3333-4444-555555555555"
	second["email"] = "user-b@idleleo"
	settings["clients"] = append(clients, second)
	patched, _ := json.Marshal(root)
	_, _, err := EditRuntime(patched, EditDefaults{Mode: ModeReality, PublicPort: 443},
		EditRequest{UUID: "11111111-2222-3333-4444-555555555555"})
	if err == nil {
		t.Fatal("multi-user config must refuse a global uuid rewrite")
	}
	// The message must be actionable, not a vague pointer to another command.
	for _, want := range []string{"idleleo xray user uuid --email " + primaryEmail,
		"--new-uuid 11111111-2222-3333-4444-555555555555", "would drop them"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q missing %q", err, want)
		}
	}
}

func TestEditRejectsFrontOwnedFields(t *testing.T) {
	raw := editBase(t)
	if _, _, err := EditRuntime(raw, EditDefaults{Mode: ModeRealityNginx, PublicPort: 443},
		EditRequest{Listen: "127.0.0.1"}); err == nil || !strings.Contains(err.Error(), "--listen") {
		t.Fatalf("nginx-front listen edit must be rejected, got %v", err)
	}
	if _, _, err := EditRuntime(raw, EditDefaults{Mode: ModeReality, PublicPort: 443},
		EditRequest{Target: "example.com:443"}); err != nil {
		// reality target is legal; only non-reality must fail
		t.Fatal(err)
	}
	spec := Spec{Mode: ModeTLS, Transport: TransportWS}
	if _, err := applyEditRequest(&spec, EditDefaults{Mode: ModeTLS}, EditRequest{Target: "example.com:443"}); err == nil ||
		!strings.Contains(err.Error(), "Reality") {
		t.Fatalf("target edit outside reality must be rejected, got %v", err)
	}
}

func TestEditNoOpWhenNothingRequested(t *testing.T) {
	raw := editBase(t)
	g, res, err := EditRuntime(raw, EditDefaults{Mode: ModeReality, PublicPort: 443}, EditRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.NoChanges {
		t.Fatalf("empty request must be a no-op: %+v", res)
	}
	before, _ := parseRuntime(raw)
	after, _ := parseRuntime(g.Config)
	if b, _ := json.Marshal(before); string(b) != string(mustMarshal(after)) {
		t.Fatalf("no-op edit rewrote the config")
	}
}

func TestEditPublicPortOnNginxFrontIsNotANoOp(t *testing.T) {
	stubCanBind(t, func(string, int) bool { return true })
	base, err := Generate(Spec{Mode: ModeRealityNginx, Domain: "example.com", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	patched, res, err := EditRuntime(base.Config,
		EditDefaults{Mode: ModeRealityNginx, PublicPort: 443}, EditRequest{PublicPort: 8443})
	if err != nil {
		t.Fatal(err)
	}
	if res.NoChanges {
		t.Fatalf("public-port edit on a front must not be reported as a no-op: %+v", res)
	}
	if res.PublicPort != 8443 || patched.PublicPort != 8443 {
		t.Fatalf("public port not applied: result=%d generated=%d", res.PublicPort, patched.PublicPort)
	}
	if !strings.Contains(patched.NginxConf, "listen 8443") {
		t.Fatalf("generated front does not listen on 8443:\n%s", patched.NginxConf)
	}
	// Passing the live value back must still be a no-op, not a needless reload.
	_, same, err := EditRuntime(base.Config,
		EditDefaults{Mode: ModeRealityNginx, PublicPort: 443}, EditRequest{PublicPort: 443})
	if err != nil {
		t.Fatal(err)
	}
	if !same.NoChanges {
		t.Fatalf("unchanged public port must stay a no-op: %+v", same)
	}
}

func mustMarshal(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func editTLSBase(t *testing.T) ([]byte, EditDefaults) {
	t.Helper()
	stubCanBind(t, func(string, int) bool { return true })
	g, err := Generate(Spec{
		Mode: ModeTLS, Transport: TransportWS, Domain: "example.com",
		Port: 10080, WSPort: 10080, PublicPort: 8443,
	})
	if err != nil {
		t.Fatal(err)
	}
	return g.Config, EditDefaults{
		Mode: ModeTLS, PublicPort: 8443, Domain: "example.com",
		CertFile: DefaultCertFile, KeyFile: DefaultKeyFile,
	}
}

func TestEditTLSDomainRewritesNginxWithoutRuntimeDiff(t *testing.T) {
	raw, base := editTLSBase(t)
	g, res, err := EditRuntime(raw, base, EditRequest{Domain: "new.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if res.NoChanges {
		t.Fatalf("a domain edit must not be reported as no-op: %+v", res)
	}
	if res.Domain != "new.example.com" {
		t.Fatalf("domain = %q", res.Domain)
	}
	if len(res.Diff) != 0 {
		t.Fatalf("the TLS domain is front-owned; runtime diff = %v", res.Diff)
	}
	if !strings.Contains(g.NginxConf, "server_name           new.example.com;") {
		t.Fatalf("nginx server_name not rewritten:\n%s", g.NginxConf)
	}
	if !strings.Contains(g.NginxConf, DefaultCertFile) || !strings.Contains(g.NginxConf, DefaultKeyFile) {
		t.Fatal("a domain edit must keep the configured certificate pair")
	}
	if diff, err := diffRuntime(raw, g.Config); err != nil || len(diff) != 0 {
		t.Fatalf("runtime config changed: diff=%v err=%v", diff, err)
	}
}

func TestEditTLSCertificatePairIsAFrontOwnedChange(t *testing.T) {
	raw, base := editTLSBase(t)
	g, res, err := EditRuntime(raw, base, EditRequest{
		CertFile: "/etc/idleleo/cert/example.com.crt", KeyFile: "/etc/idleleo/cert/example.com.key",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.NoChanges {
		t.Fatalf("a certificate edit must rewrite Nginx: %+v", res)
	}
	if !strings.Contains(g.NginxConf, "ssl_certificate       /etc/idleleo/cert/example.com.crt;") {
		t.Fatalf("certificate path not applied:\n%s", g.NginxConf)
	}
	if !strings.Contains(g.NginxConf, "ssl_certificate_key   /etc/idleleo/cert/example.com.key;") {
		t.Fatalf("key path not applied:\n%s", g.NginxConf)
	}
	if res.CertFile != "/etc/idleleo/cert/example.com.crt" || res.KeyFile != "/etc/idleleo/cert/example.com.key" {
		t.Fatalf("effective pair = %q %q", res.CertFile, res.KeyFile)
	}
}

func TestEditTLSNoOpWhenValuesMatch(t *testing.T) {
	raw, base := editTLSBase(t)
	_, res, err := EditRuntime(raw, base, EditRequest{Domain: "example.com", CertFile: DefaultCertFile})
	if err != nil {
		t.Fatal(err)
	}
	if !res.NoChanges {
		t.Fatalf("repeating the live values must be a no-op: %+v", res)
	}
}

func TestEditRejectsTLSOwnedFieldsOutsideTLSMode(t *testing.T) {
	raw := editBase(t)
	if _, _, err := EditRuntime(raw, EditDefaults{Mode: ModeReality, PublicPort: 443},
		EditRequest{Domain: "example.com"}); err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("reality must reject --domain, got %v", err)
	}
	if _, _, err := EditRuntime(raw, EditDefaults{Mode: ModeReality, PublicPort: 443},
		EditRequest{CertFile: "/tmp/a.crt"}); err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("reality must reject --cert, got %v", err)
	}
}

// TestEditPublicPortWithAPIInbound guards the Round159 defect: after
// `xray api enable` the runtime carries a dokodemo-door API inbound without
// streamSettings. The editor classified it as a raw transport and refused every
// edit with "unsupported inbound network combination [ws raw]".
func TestEditPublicPortWithAPIInbound(t *testing.T) {
	stubCanBind(t, func(string, int) bool { return true })
	g, err := Generate(Spec{Mode: ModeTLS, Transport: TransportWS, Domain: "node.example.com", PublicPort: 443})
	if err != nil {
		t.Fatal(err)
	}
	root, err := parseRuntime(g.Config)
	if err != nil {
		t.Fatal(err)
	}
	root["api"] = map[string]any{"tag": "api", "services": []any{"StatsService", "HandlerService"}}
	root["stats"] = map[string]any{}
	root["inbounds"] = append(asSlice(root["inbounds"]), map[string]any{
		"listen":   "127.0.0.1",
		"port":     10085,
		"protocol": "dokodemo-door",
		"settings": map[string]any{"address": "127.0.0.1"},
		"tag":      "api",
	})
	raw := mustJSON(root)
	edited, result, err := EditRuntime(raw, EditDefaults{Mode: ModeTLS, PublicPort: 443, Domain: "node.example.com"}, EditRequest{PublicPort: 8443})
	if err != nil {
		t.Fatalf("editing a config with an API inbound must not fail: %v", err)
	}
	if edited.PublicPort != 8443 || result.PublicPort != 8443 {
		t.Fatalf("public port = %d/%d, want 8443", edited.PublicPort, result.PublicPort)
	}
	if edited.Transport != TransportWS {
		t.Fatalf("transport = %q, want %q", edited.Transport, TransportWS)
	}
}

// TestEditKeepsAuxiliaryInboundOrder guards the api-first layout: `xray api
// enable` prepends the API endpoint, so appending it after regeneration made the
// drift guard refuse every scalar edit. The edit must keep the live order and
// keep api/stats/policy explicitly, not merely avoid an error.
func TestEditKeepsAuxiliaryInboundOrder(t *testing.T) {
	stubCanBind(t, func(string, int) bool { return true })
	g, err := Generate(Spec{Mode: ModeTLS, Transport: TransportWS, Domain: "node.example.com", PublicPort: 443})
	if err != nil {
		t.Fatal(err)
	}
	root, err := parseRuntime(g.Config)
	if err != nil {
		t.Fatal(err)
	}
	apiSection := map[string]any{"tag": "api", "services": []any{"StatsService", "HandlerService"}}
	statsSection := map[string]any{}
	policySection := map[string]any{"levels": map[string]any{"0": map[string]any{"statsUserUplink": true}}}
	apiInbound := map[string]any{
		"listen": "127.0.0.1", "port": 10085, "protocol": "dokodemo-door",
		"settings": map[string]any{"address": "127.0.0.1"}, "tag": "api",
	}
	apiRule := map[string]any{"type": "field", "inboundTag": []any{"api"}, "outboundTag": "api"}
	root["api"] = apiSection
	root["stats"] = statsSection
	root["policy"] = policySection
	root["inbounds"] = append([]any{apiInbound}, asSlice(root["inbounds"])...)
	routing := asMap(root["routing"])
	rules := asSlice(routing["rules"])
	routing["rules"] = append([]any{apiRule}, rules...)
	root["routing"] = routing
	raw := mustJSON(root)

	edited, _, err := EditRuntime(raw, EditDefaults{Mode: ModeTLS, PublicPort: 443, Domain: "node.example.com"}, EditRequest{PublicPort: 8443})
	if err != nil {
		t.Fatalf("editing an api-first config must not fail: %v", err)
	}
	editedRoot, err := parseRuntime(edited.Config)
	if err != nil {
		t.Fatal(err)
	}
	inbounds := asSlice(editedRoot["inbounds"])
	if len(inbounds) < 2 || asString(asMap(inbounds[0])["tag"]) != "api" {
		t.Fatalf("inbound order changed; first tag = %q", asString(asMap(inbounds[0])["tag"]))
	}
	for i, item := range inbounds[1:] {
		if !isVLESSInbound(asMap(item)) {
			t.Fatalf("inbound[%d] is not the regenerated proxy inbound: %v", i+1, item)
		}
	}
	if got := asMap(editedRoot["api"]); fmt.Sprint(got) != fmt.Sprint(apiSection) {
		t.Fatalf("api section = %v, want %v", got, apiSection)
	}
	if _, ok := editedRoot["stats"]; !ok {
		t.Fatal("stats section was dropped")
	}
	if got := asMap(editedRoot["policy"]); fmt.Sprint(got) != fmt.Sprint(policySection) {
		t.Fatalf("policy section = %v, want %v", got, policySection)
	}
	editedRules := asSlice(asMap(editedRoot["routing"])["rules"])
	if len(editedRules) == 0 || fmt.Sprint(asMap(editedRules[0])) != fmt.Sprint(apiRule) {
		t.Fatalf("auxiliary routing rule moved: %v", editedRules)
	}
	// The share link must still carry the proxy user: selecting clients from
	// inbounds[0] left api-first links with an empty id.
	liveUUID := asString(asMap(asSlice(asMap(asMap(asSlice(root["inbounds"])[1])["settings"])["clients"])[0])["id"])
	if liveUUID == "" || !strings.Contains(edited.ShareURI, liveUUID) {
		t.Fatalf("share link lost the user id: %q", edited.ShareURI)
	}
}

// TestEditPreservesFreedomSettings covers the install-time Freedom allow rule
// at the layout layer: an edit must keep the live outbound settings instead of
// dropping them (which the diff guard would refuse). The 26.11 default itself is
// a write policy: deploy.EditConfig applies it to every runtime config an edit
// rewrites (TestEditMigratesLegacyConfigFreedomRule) and deploy.Install applies
// it to preserved configs, so this layer never invents outbound settings on its
// own and a legacy config stays a pure layout patch here.
func TestEditPreservesFreedomSettings(t *testing.T) {
	stubCanBind(t, func(string, int) bool { return true })
	g, err := Generate(Spec{Mode: ModeTLS, Transport: TransportWS, Domain: "node.example.com", PublicPort: 443})
	if err != nil {
		t.Fatal(err)
	}
	withRule, added, err := EnsureFreedomAllowRule(g.Config)
	if err != nil || !added {
		t.Fatalf("EnsureFreedomAllowRule: added=%t err=%v", added, err)
	}
	edited, _, err := EditRuntime(withRule, EditDefaults{Mode: ModeTLS, PublicPort: 443, Domain: "node.example.com"}, EditRequest{PublicPort: 8443})
	if err != nil {
		t.Fatalf("editing an installed config must keep the allow rule: %v", err)
	}
	root, err := parseRuntime(edited.Config)
	if err != nil {
		t.Fatal(err)
	}
	rules := asSlice(asMap(asMap(asSlice(root["outbounds"])[0])["settings"])["finalRules"])
	if len(rules) != 1 || asString(asMap(rules[0])["action"]) != "allow" {
		t.Fatalf("edited config finalRules = %v, want the live allow rule", rules)
	}
	// The layout layer writes no outbound settings the live config did not have;
	// the writer-level default is asserted in the deploy package.
	legacy, _, err := EditRuntime(g.Config, EditDefaults{Mode: ModeTLS, PublicPort: 443, Domain: "node.example.com"}, EditRequest{PublicPort: 8443})
	if err != nil {
		t.Fatalf("legacy config without the rule must still be editable: %v", err)
	}
	legacyRoot, err := parseRuntime(legacy.Config)
	if err != nil {
		t.Fatal(err)
	}
	if settings, exists := asMap(asSlice(legacyRoot["outbounds"])[0])["settings"]; exists {
		t.Fatalf("the layout layer must not add outbound settings: %v", settings)
	}
}

func TestEditAddTransportPreservesPrimaryInbound(t *testing.T) {
	stubCanBind(t, func(string, int) bool { return true })
	g, err := Generate(Spec{Mode: ModeNone, Transport: TransportWS, Port: 18087})
	if err != nil {
		t.Fatal(err)
	}
	edited, res, err := EditRuntime(g.Config, EditDefaults{Mode: ModeNone}, EditRequest{AddTransport: TransportGRPC})
	if err != nil {
		t.Fatalf("add-transport grpc: %v", err)
	}
	inbounds := editInbounds(t, edited.Config)
	if len(inbounds) != 2 {
		t.Fatalf("inbounds=%d, want 2 (primary ws + added grpc)", len(inbounds))
	}
	if got := asString(asMap(inbounds[0]["streamSettings"])["network"]); got != TransportWS {
		t.Fatalf("primary network=%q, want preserved ws", got)
	}
	if got := asString(asMap(inbounds[1]["streamSettings"])["network"]); got != TransportGRPC {
		t.Fatalf("added network=%q, want grpc", got)
	}
	if !hasChange(res.Changed, "add-transport") {
		t.Fatalf("changed=%v, want add-transport", res.Changed)
	}
	if _, _, err := EditRuntime(edited.Config, EditDefaults{Mode: ModeNone}, EditRequest{AddTransport: TransportGRPC}); err == nil {
		t.Fatalf("adding the same transport twice must fail")
	}
}
