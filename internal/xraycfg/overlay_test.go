package xraycfg

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const overlayTestCore = `{
  "log": {"loglevel": "warning"},
  "dns": {"queryStrategy": "UseIPv4", "servers": ["1.1.1.1"]},
  "inbounds": [
    {"tag": "VLESS-Reality-in", "listen": "0.0.0.0", "port": 443, "protocol": "vless"},
    {"tag": "api", "listen": "127.0.0.1", "port": 9403, "protocol": "dokodemo-door"}
  ],
  "outbounds": [
    {"tag": "direct", "protocol": "freedom"},
    {"tag": "blocked", "protocol": "blackhole"}
  ],
  "routing": {
    "domainStrategy": "AsIs",
    "rules": [
      {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
      {"type": "field", "inboundTag": ["VLESS-Reality-in"], "outboundTag": "direct"}
    ]
  }
}`

func TestParseOverlayRejectsNonObjectAndTrailingData(t *testing.T) {
	if _, err := ParseOverlay([]byte("")); err == nil {
		t.Fatal("empty overlay accepted")
	}
	var jerr *OverlayJSONError
	if _, err := ParseOverlay([]byte("[1,2]")); !errors.As(err, &jerr) {
		t.Fatalf("array overlay error = %v, want OverlayJSONError", err)
	}
	if _, err := ParseOverlay([]byte(`{"dns":{}} trailing`)); !errors.As(err, &jerr) {
		t.Fatalf("trailing data error = %v, want OverlayJSONError", err)
	}
}

func TestValidateOverlayReportsSchemaAndConstraintViolations(t *testing.T) {
	ov, err := ParseOverlay([]byte(`{
	  "api": {"tag": "api"},
	  "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "user-a", "protocol": "socks"}],
	  "inbounds": [
	    {"tag": "VLESS-Reality-in", "protocol": "socks", "listen": "127.0.0.1", "port": 1080},
	    {"tag": "user-in-1", "protocol": "socks", "port": 1081},
	    {"tag": "user-in-2", "protocol": "socks", "listen": "127.0.0.1", "port": 9443},
	    {"tag": "user-in-3", "protocol": "socks", "listen": "127.0.0.1", "port": 443},
	    {"tag": "user-in-4", "protocol": "socks", "listen": "0.0.0.0", "port": 1082}
	  ],
	  "routing": {"rules": [
	    {"type": "field", "domain": ["example.com"]},
	    {"type": "field", "outboundTag": "blocked"}
	  ]}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	issues := ValidateOverlay(ov, []byte(overlayTestCore), CompileOptions{})
	byCode := map[string]int{}
	for _, issue := range issues {
		byCode[issue.Code]++
	}
	for _, want := range []string{"forbidden-key", "reserved-tag", "listen-required", "reserved-port", "port-conflict", "non-loopback-listen", "rule-missing-target", "unconditional-block"} {
		if byCode[want] == 0 {
			t.Fatalf("missing issue %q in %+v", want, issues)
		}
	}
	if _, _, err := CompileOverlay([]byte(overlayTestCore), ov, CompileOptions{}); err == nil {
		t.Fatal("compile accepted an invalid overlay")
	} else {
		var ierr *OverlayInvalidError
		if !errors.As(err, &ierr) {
			t.Fatalf("compile error = %v, want OverlayInvalidError", err)
		}
	}
	// --allow-non-loopback removes only the non-loopback complaint.
	allowed := ValidateOverlay(ov, []byte(overlayTestCore), CompileOptions{AllowNonLoopback: true})
	for _, issue := range allowed {
		if issue.Code == "non-loopback-listen" {
			t.Fatalf("allow-non-loopback still reported: %+v", issue)
		}
	}
}

func TestCompileOverlayIsDeterministicAndKeepsStructure(t *testing.T) {
	ov, err := ParseOverlay([]byte(`{
	  "dns": {"servers": ["8.8.8.8"]},
	  "outbounds": [{"tag": "user-socks", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 1080}]}}],
	  "inbounds": [{"tag": "user-socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": 1080, "settings": {"auth": "noauth", "udp": true}}],
	  "routing": {"rules": [{"type": "field", "domain": ["example.com"], "outboundTag": "user-socks"}]},
	  "metrics": {"tag": "metrics"},
	  "futureFeature": {"enabled": true}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	first, report, err := CompileOverlay([]byte(overlayTestCore), ov, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := CompileOverlay([]byte(overlayTestCore), ov, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("compile is not deterministic")
	}
	var doc map[string]any
	if err := json.Unmarshal(first, &doc); err != nil {
		t.Fatal(err)
	}
	dns := doc["dns"].(map[string]any)
	if dns["queryStrategy"] != "UseIPv4" {
		t.Fatalf("dns shallow merge lost queryStrategy: %v", dns)
	}
	if _, ok := dns["servers"]; !ok {
		t.Fatal("dns servers missing")
	}
	outbounds := doc["outbounds"].([]any)
	if len(outbounds) != 3 || outbounds[2].(map[string]any)["tag"] != "user-socks" {
		t.Fatalf("outbounds = %v", outbounds)
	}
	inbounds := doc["inbounds"].([]any)
	if len(inbounds) != 3 || inbounds[2].(map[string]any)["tag"] != "user-socks-in" {
		t.Fatalf("inbounds = %v", inbounds)
	}
	rules := doc["routing"].(map[string]any)["rules"].([]any)
	if len(rules) != 3 {
		t.Fatalf("rules = %v", rules)
	}
	// The overlay rule sits after managed rules and before the fallback direct rule.
	if rules[1].(map[string]any)["outboundTag"] != "user-socks" || rules[2].(map[string]any)["outboundTag"] != "direct" {
		t.Fatalf("rule order = %v", rules)
	}
	if _, ok := doc["futureFeature"]; !ok {
		t.Fatal("unknown key was dropped instead of passed through")
	}
	if len(report.UnknownKeys) != 1 || report.UnknownKeys[0] != "futureFeature" {
		t.Fatalf("unknownKeys = %v", report.UnknownKeys)
	}
	if report.CompiledSHA256 == "" || report.OverlaySHA256 != ov.SHA256 {
		t.Fatalf("report digests = %+v", report)
	}
}

func TestCompileOverlayBlockAppliedKeepsDomainStrategy(t *testing.T) {
	core := strings.Replace(overlayTestCore, `"domainStrategy": "AsIs"`, `"domainStrategy": "IPIfNonMatch"`, 1)
	ov, err := ParseOverlay([]byte(`{"routing":{"domainStrategy":"AsIs","rules":[{"type":"field","domain":["example.com"],"outboundTag":"direct"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	compiled, report, err := CompileOverlay([]byte(core), ov, CompileOptions{BlockApplied: true})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(compiled, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["routing"].(map[string]any)["domainStrategy"] != "IPIfNonMatch" {
		t.Fatalf("domainStrategy overridden while blocking applied: %v", doc["routing"])
	}
	if len(report.Warnings) == 0 {
		t.Fatal("expected a warning that domainStrategy was ignored")
	}
}

func TestDiffConfigsReportsLeafPathsAndChangedKeys(t *testing.T) {
	ov, err := ParseOverlay([]byte(`{"dns":{"servers":["8.8.8.8"]},"routing":{"rules":[{"type":"field","domain":["example.com"],"outboundTag":"direct"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	compiled, _, err := CompileOverlay([]byte(overlayTestCore), ov, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	entries, changed, err := DiffConfigs([]byte(overlayTestCore), compiled)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("diff is empty")
	}
	joined := ""
	for _, e := range entries {
		joined += e.Path + ":" + e.Op + ";"
	}
	if !strings.Contains(joined, "dns.servers") || !strings.Contains(joined, "routing.rules") {
		t.Fatalf("diff entries = %s", joined)
	}
	if len(changed) != 2 || changed[0] != "dns" || changed[1] != "routing" {
		t.Fatalf("changed = %v", changed)
	}
	same, _, err := DiffConfigs([]byte(overlayTestCore), []byte(overlayTestCore))
	if err != nil || len(same) != 0 {
		t.Fatalf("identical configs diff = %v %v", same, err)
	}
}
