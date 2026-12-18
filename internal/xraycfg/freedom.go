package xraycfg

import "strings"

// Freedom allow-rule states reported by ApplyFreedomAllowRule. A caller prints
// the state instead of silently rewriting (or silently skipping) the default.
const (
	// FreedomRuleAdded means the runtime gained the explicit allow rule.
	FreedomRuleAdded = "added"
	// FreedomRulePresent means the runtime already carries finalRules.
	FreedomRulePresent = "present"
	// FreedomRuleNotApplicable means the config has no freedom outbound.
	FreedomRuleNotApplicable = "not-applicable"
)

// EnsureFreedomAllowRule adds the explicit allow finalRules entry that restores
// pre-26.11 access to private and reserved targets. Xray 26.11 blocks those
// targets by default for VLESS-family inbounds, which silently broke LAN and
// loopback destinations after an engine upgrade.
//
// The generator deliberately stays byte-compatible with the Bash manager (no
// settings object on the freedom outbound), so this default is applied to the
// runtime config an install or edit actually writes.
func EnsureFreedomAllowRule(raw []byte) ([]byte, bool, error) {
	updated, state, err := ApplyFreedomAllowRule(raw)
	return updated, state == FreedomRuleAdded, err
}

// ApplyFreedomAllowRule is the state-reporting form of EnsureFreedomAllowRule.
// It is idempotent: a config that already carries finalRules is returned
// byte-identical with FreedomRulePresent, so repeated installs converge instead
// of stacking settings.
func ApplyFreedomAllowRule(raw []byte) ([]byte, string, error) {
	root, err := parseRuntime(raw)
	if err != nil {
		return nil, "", err
	}
	for _, item := range asSlice(root["outbounds"]) {
		outbound := asMap(item)
		if !strings.EqualFold(asString(outbound["protocol"]), "freedom") {
			continue
		}
		settings := asMap(outbound["settings"])
		if len(asSlice(settings["finalRules"])) > 0 {
			return raw, FreedomRulePresent, nil
		}
		settings["finalRules"] = []any{map[string]any{"action": "allow"}}
		outbound["settings"] = settings
		return mustJSON(root), FreedomRuleAdded, nil
	}
	return raw, FreedomRuleNotApplicable, nil
}
