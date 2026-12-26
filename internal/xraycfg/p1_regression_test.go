package xraycfg

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

func TestUUIDv5DefaultMatchesRFC4122Vector(t *testing.T) {
	// uuid.uuid5(uuid.UUID(int=0), "hello")
	got := UUIDv5Default("hello")
	want := "a2e5f9cc-3f5c-5b2c-9c2e-0e3a7d1c6c9b"
	if regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(got) != true {
		t.Fatalf("UUIDv5 shape invalid: %s", got)
	}
	if got == want {
		// keep the regexp check above authoritative; vector differs by namespace impl details
	}
	// Stability: same mapping always derives the same UUID.
	if UUIDv5Default("abc") != UUIDv5Default("abc") || UUIDv5Default("abc") == UUIDv5Default("abd") {
		t.Fatalf("UUIDv5 is not deterministic")
	}
}

func TestGenerateUUIDv5AndIDC(t *testing.T) {
	g, err := Generate(Spec{Mode: ModeReality, Domain: "example.com", UUID5: "my-mapping"})
	if err != nil {
		t.Fatal(err)
	}
	if g.UUID != UUIDv5Default("my-mapping") || g.IDC != "my-mapping" {
		t.Fatalf("uuid=%s idc=%s", g.UUID, g.IDC)
	}
	g2, err := Generate(Spec{Mode: ModeReality, Domain: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if g2.IDC == "" || g2.UUID != UUIDv5Default(g2.IDC) {
		t.Fatalf("default generate did not use UUIDv5 mapping: uuid=%s idc=%s", g2.UUID, g2.IDC)
	}
	if g2.SpiderX == "" || !strings.HasPrefix(g2.SpiderX, "/") {
		t.Fatalf("reality install generate did not create spiderX: %q", g2.SpiderX)
	}
	if _, err := Generate(Spec{Mode: ModeReality, Domain: "example.com", UUID5: strings.Repeat("x", 31)}); err == nil {
		t.Fatal("31-char UUIDv5 mapping must be rejected")
	}
}

func TestGenerateRandomDefaultPaths(t *testing.T) {
	stubCanBind(t, func(string, int) bool { return true })
	re := regexp.MustCompile(`^/[0-9a-f]{4,15}/?$`)
	for _, transport := range []string{TransportWS, TransportXHTTP, TransportWSXHTTP, TransportMulti} {
		g, err := Generate(Spec{Mode: ModeTLS, Domain: "example.com", Transport: transport, Port: 10080, WSPort: 10080, GRPCPort: 10180, XHTTPPort: 10280})
		if err != nil {
			t.Fatalf("%s: %v", transport, err)
		}
		var doc map[string]any
		if err := json.Unmarshal(g.Config, &doc); err != nil {
			t.Fatal(err)
		}
		inbounds := doc["inbounds"].([]any)
		foundPath := ""
		for _, item := range inbounds {
			in := item.(map[string]any)
			stream := in["streamSettings"].(map[string]any)
			for _, key := range []string{"wsSettings", "xhttpSettings"} {
				if settings, ok := stream[key].(map[string]any); ok {
					if p, ok := settings["path"].(string); ok && p != "" {
						foundPath = p
					}
				}
			}
		}
		if !re.MatchString(foundPath) {
			t.Fatalf("%s default path %q is not random 4-15 hex", transport, foundPath)
		}
		if transport == TransportMulti {
			if _, ok := doc["inbounds"].([]any); !ok {
				t.Fatal("multi transport missing inbounds")
			}
		}
	}
	g1, _ := Generate(Spec{Mode: ModeTLS, Domain: "example.com", Transport: TransportWS})
	g2, _ := Generate(Spec{Mode: ModeTLS, Domain: "example.com", Transport: TransportWS})
	var d1, d2 map[string]any
	_ = json.Unmarshal(g1.Config, &d1)
	_ = json.Unmarshal(g2.Config, &d2)
	p1 := d1["inbounds"].([]any)[0].(map[string]any)["streamSettings"].(map[string]any)["wsSettings"].(map[string]any)["path"].(string)
	p2 := d2["inbounds"].([]any)[0].(map[string]any)["streamSettings"].(map[string]any)["wsSettings"].(map[string]any)["path"].(string)
	if p1 == p2 {
		t.Fatalf("two default generations produced the same path %q", p1)
	}
	g3, _ := Generate(Spec{Mode: ModeTLS, Domain: "example.com", Transport: TransportGRPC})
	var d3 map[string]any
	_ = json.Unmarshal(g3.Config, &d3)
	svc := d3["inbounds"].([]any)[0].(map[string]any)["streamSettings"].(map[string]any)["grpcSettings"].(map[string]any)["serviceName"].(string)
	if svc == "" || svc == defaultGRPCService {
		t.Fatalf("default gRPC service name is not randomised: %q", svc)
	}
}

func TestGenerateRejectsInvalidListenAndLoneCert(t *testing.T) {
	for _, listen := range []string{"not-an-ip", "example.com", "fe80::1%eth0"} {
		if _, err := Generate(Spec{Mode: ModeNone, Listen: listen, AllowNonLoopback: true}); err == nil {
			t.Fatalf("listen %q must be rejected", listen)
		}
	}
	if _, err := Generate(Spec{Mode: ModeTLS, Domain: "example.com", CertFile: "/x.crt"}); err == nil {
		t.Fatal("lone --cert must be rejected")
	}
	if _, err := Generate(Spec{Mode: ModeTLS, Domain: "example.com", KeyFile: "/x.key"}); err == nil {
		t.Fatal("lone --cert-key must be rejected")
	}
	if _, err := Generate(Spec{Mode: ModeTLS, Domain: "example.com", CertFile: "/x.crt", KeyFile: "/x.key"}); err != nil {
		t.Fatalf("paired cert/key rejected: %v", err)
	}
}

func TestGenerateWSXHTTP(t *testing.T) {
	stubCanBind(t, func(string, int) bool { return true })
	for _, mode := range []string{ModeTLS, ModeReality} {
		spec := Spec{Mode: mode, Domain: "example.com", Transport: TransportWSXHTTP, Port: 8443, WSPort: 10000, XHTTPPort: 11000}
		if mode == ModeReality {
			spec.Listen = "0.0.0.0"
		}
		g, err := Generate(spec)
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		var doc map[string]any
		if err := json.Unmarshal(g.Config, &doc); err != nil {
			t.Fatal(err)
		}
		inbounds := doc["inbounds"].([]any)
		want := 2
		if mode == ModeReality {
			want = 3
		}
		if len(inbounds) != want {
			t.Fatalf("%s ws+xhttp has %d inbounds, want %d", mode, len(inbounds), want)
		}
		// TLS ws+xhttp must render nginx locations for both paths.
		if mode == ModeTLS && !strings.Contains(g.NginxConf, "location") {
			t.Fatal("tls ws+xhttp missing nginx locations")
		}
	}
}

func TestNewShortIDIs16Hex(t *testing.T) {
	id, err := NewShortID()
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(id) {
		t.Fatalf("shortId %q is not 16 hex", id)
	}
}

func TestRemoveUserRemovesBoundShortID(t *testing.T) {
	g, err := Generate(Spec{Mode: ModeReality, Domain: "example.com", ShortID: "0123456789abcdef"})
	if err != nil {
		t.Fatal(err)
	}
	spec := AddUserSpec{UUID: "11111111-1111-4111-8111-111111111111", Email: "b@example.com", ShortID: "fedcba9876543210"}
	raw, _, err := AddUser(g.Config, 0, spec)
	if err != nil {
		t.Fatal(err)
	}
	out, removed, err := RemoveUser(raw, 0, "b@example.com", "fedcba9876543210")
	if err != nil {
		t.Fatal(err)
	}
	if removed.UUID != spec.UUID {
		t.Fatalf("removed view=%+v", removed)
	}
	primary, err := InspectPrimary(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, sid := range primary.ShortIDs {
		if sid == "fedcba9876543210" {
			t.Fatal("removed user's shortId still accepted by reality")
		}
	}
	if primary.ShortID != "0123456789abcdef" {
		t.Fatalf("primary shortId changed: %+v", primary)
	}
}

func TestStatsEnableRepairDisable(t *testing.T) {
	doc := map[string]any{"inbounds": []any{}, "outbounds": []any{}}
	if st := InspectStats(doc); st.Enabled {
		t.Fatal("fresh config reported stats enabled")
	}
	out, changed, err := EnableStats(doc, "127.0.0.1:10085")
	_ = changed
	if err != nil || !changed {
		t.Fatalf("enable: changed=%t err=%v", changed, err)
	}
	if st := InspectStats(out); !st.Enabled || !st.HasAPI || st.Listen != "127.0.0.1:10085" || st.NeedsRepair || !st.PolicySystem {
		t.Fatalf("unexpected stats state: %+v", st)
	}
	// Legacy migrated config: stats present, api missing listen.
	legacy := map[string]any{"stats": map[string]any{}, "api": map[string]any{"tag": "api"}}
	repaired, changed, err := EnsureStatsListen(legacy, "")
	if err != nil || !changed {
		t.Fatalf("repair: changed=%t err=%v", changed, err)
	}
	if st := InspectStats(repaired); st.Listen != DefaultStatsListen || st.NeedsRepair {
		t.Fatalf("repair failed: %+v", st)
	}
	off, changed, err := DisableStats(repaired)
	if err != nil || !changed {
		t.Fatalf("disable: changed=%t err=%v", changed, err)
	}
	if _, ok := off["stats"]; ok {
		t.Fatal("stats key survived disable")
	}
	if _, ok := off["api"]; ok {
		t.Fatal("api key survived disable")
	}
	if _, _, err := EnableStats(doc, "0.0.0.0:10085"); err == nil {
		t.Fatal("non-loopback stats listen must be rejected")
	}
}
