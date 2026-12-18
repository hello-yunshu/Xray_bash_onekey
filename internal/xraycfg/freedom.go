package xraycfg

import "strings"

// EnsureFreedomAllowRule adds the explicit allow finalRules entry that restores
// pre-26.11 access to private and reserved targets. Xray 26.11 blocks those
// targets by default for VLESS-family inbounds, which silently broke LAN and
// loopback destinations after an engine upgrade.
//
// The generator deliberately stays byte-compatible with the Bash manager (no
// settings object on the freedom outbound), so this default is applied to the
// runtime config an install or edit actually writes.
func EnsureFreedomAllowRule(raw []byte) ([]byte, bool, error) {
	root, err := parseRuntime(raw)
	if err != nil {
		return nil, false, err
	}
	for _, item := range asSlice(root["outbounds"]) {
		outbound := asMap(item)
		if !strings.EqualFold(asString(outbound["protocol"]), "freedom") {
			continue
		}
		settings := asMap(outbound["settings"])
		if len(asSlice(settings["finalRules"])) > 0 {
			return raw, false, nil
		}
		if settings == nil {
			settings = map[string]any{}
		}
		settings["finalRules"] = []any{map[string]any{"action": "allow"}}
		outbound["settings"] = settings
		return mustJSON(root), true, nil
	}
	return raw, false, nil
}
