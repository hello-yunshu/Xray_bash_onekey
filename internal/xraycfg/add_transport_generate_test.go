package xraycfg

import (
	"strings"
	"testing"
)

func inboundField(t *testing.T, in map[string]any, key string) string {
	t.Helper()
	stream := asMap(in["streamSettings"])
	return asString(stream[key])
}

func TestGenerateExtraTransportsKeepNonePrimaryInbound(t *testing.T) {
	stubCanBind(t, func(string, int) bool { return true })
	g, err := Generate(Spec{
		Mode: ModeNone, Transport: TransportWS, Listen: "0.0.0.0", AllowNonLoopback: true, Port: 18087, WSPort: 18087,
		ExtraTransports: []string{TransportGRPC}, GRPCPort: 18088,
	})
	if err != nil {
		t.Fatal(err)
	}
	in := multiInbounds(t, g)
	if len(in) != 2 {
		t.Fatalf("inbounds=%d, want primary ws + added grpc", len(in))
	}
	if got := inboundField(t, in[0], "network"); got != TransportWS {
		t.Fatalf("primary network=%q, want ws", got)
	}
	if got := int(in[0]["port"].(float64)); got != 18087 {
		t.Fatalf("primary port=%d, want 18087", got)
	}
	if got := inboundField(t, in[1], "network"); got != TransportGRPC {
		t.Fatalf("added network=%q, want grpc", got)
	}
	if got := int(in[1]["port"].(float64)); got != 18088 {
		t.Fatalf("added port=%d, want 18088", got)
	}
	info, err := ShareConfig(g.Config, ShareOptions{})
	if err != nil {
		t.Fatalf("default share: %v", err)
	}
	if info.Transport != TransportWS || info.Port != 18087 || !strings.Contains(info.ShareURI, "type=ws") {
		t.Fatalf("default share lost the primary ws inbound: %+v", info)
	}
	added, err := ShareConfig(g.Config, ShareOptions{InboundIndex: 1, InboundIndexSet: true})
	if err != nil {
		t.Fatalf("added transport share: %v", err)
	}
	if added.Transport != TransportGRPC || added.Port != 18088 {
		t.Fatalf("explicit added inbound share=%+v", added)
	}
}

func TestGenerateExtraTransportsKeepTLSPrimaryInbound(t *testing.T) {
	stubCanBind(t, func(string, int) bool { return true })
	g, err := Generate(Spec{
		Mode: ModeTLS, Domain: "example.com", Transport: TransportWS, Port: 10080, WSPort: 10080,
		PublicPort: 8443, ExtraTransports: []string{TransportXHTTP}, XHTTPPort: 10081,
	})
	if err != nil {
		t.Fatal(err)
	}
	in := multiInbounds(t, g)
	if len(in) != 2 {
		t.Fatalf("inbounds=%d, want primary ws + added xhttp", len(in))
	}
	if got := inboundField(t, in[0], "network"); got != TransportWS {
		t.Fatalf("primary network=%q, want ws", got)
	}
	if got := int(in[0]["port"].(float64)); got != 10080 {
		t.Fatalf("primary port=%d, want 10080", got)
	}
	if got := inboundField(t, in[1], "network"); got != TransportXHTTP {
		t.Fatalf("added network=%q, want xhttp", got)
	}
	if got := int(in[1]["port"].(float64)); got != 10081 {
		t.Fatalf("added xhttp port=%d, want 10081", got)
	}
	if listen := asString(in[1]["listen"]); listen != "127.0.0.1" {
		t.Fatalf("TLS added transport listen=%q, want loopback", listen)
	}
	if !strings.Contains(g.NginxConf, "10081") && !fragmentsContain(g, "10081") {
		t.Fatalf("Nginx front has no backend for the added xhttp port 10081")
	}
	info, err := ShareConfig(g.Config, ShareOptions{Host: "example.com", PublicSecurity: "tls", PublicPort: 8443})
	if err != nil {
		t.Fatalf("share: %v", err)
	}
	if info.Transport != TransportWS || info.Port != 8443 || !strings.Contains(info.ShareURI, "security=tls") {
		t.Fatalf("default share lost the TLS ws primary: %+v", info)
	}
}

func fragmentsContain(g Generated, needle string) bool {
	for _, body := range g.NginxFragments {
		if strings.Contains(body, needle) {
			return true
		}
	}
	return false
}

func TestGenerateRejectsDuplicateAndUnsupportedExtraTransports(t *testing.T) {
	cases := []struct {
		name    string
		spec    Spec
		wantErr string
	}{
		{
			name:    "extra repeats primary",
			spec:    Spec{Mode: ModeNone, Transport: TransportWS, Port: 18090, ExtraTransports: []string{TransportWS}},
			wantErr: "already configured",
		},
		{
			name:    "extra repeats extra",
			spec:    Spec{Mode: ModeNone, Transport: TransportWS, Port: 18090, ExtraTransports: []string{TransportGRPC, TransportGRPC}},
			wantErr: "already configured",
		},
		{
			name:    "unknown extra",
			spec:    Spec{Mode: ModeNone, Transport: TransportWS, Port: 18090, ExtraTransports: []string{"quic"}},
			wantErr: "unsupported added transport",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Generate(tc.spec)
			if err == nil {
				t.Fatalf("Generate succeeded, want error %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err=%v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestRealitySingleTransportKeepsRawPrimaryPlusRequested(t *testing.T) {
	g, err := Generate(Spec{Mode: ModeReality, Domain: "example.com", Transport: TransportWS, Port: 19091})
	if err != nil {
		t.Fatal(err)
	}
	in := multiInbounds(t, g)
	if len(in) != 2 {
		t.Fatalf("inbounds=%d, want raw primary + ws", len(in))
	}
	if got := inboundField(t, in[0], "network"); got != TransportRaw {
		t.Fatalf("primary network=%q, want raw", got)
	}
	if sec := inboundField(t, in[0], "security"); sec != "reality" {
		t.Fatalf("primary security=%q, want reality", sec)
	}
	if got := inboundField(t, in[1], "network"); got != TransportWS {
		t.Fatalf("added network=%q, want ws", got)
	}
}
func TestRealityExtraTransportsIgnoredWithoutDuplication(t *testing.T) {
	g, err := Generate(Spec{Mode: ModeReality, Domain: "example.com", Transport: TransportWS, Port: 19090, ExtraTransports: []string{TransportWS}})
	if err != nil {
		t.Fatalf("reality extra list must not fail the raw+ws generation: %v", err)
	}
	in := multiInbounds(t, g)
	if len(in) != 2 {
		t.Fatalf("reality inbounds=%d, want raw primary + ws only", len(in))
	}
	if got := inboundField(t, in[0], "network"); got != TransportRaw {
		t.Fatalf("primary network=%q, want raw", got)
	}
	if got := inboundField(t, in[1], "network"); got != TransportWS {
		t.Fatalf("added network=%q, want ws", got)
	}
}
