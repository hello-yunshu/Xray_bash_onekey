package xraycfg

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// OverlaySchemaVersion is the wire schema of every overlay JSON report.
const OverlaySchemaVersion = 1

// OverlayAllowedKeys are the top-level overlay keys the contract merges.
var OverlayAllowedKeys = []string{
	"dns", "routing", "outbounds", "inbounds", "log", "policy",
	"observatory", "burstObservatory", "fakedns", "reverse", "metrics", "browserForwarder",
}

// OverlayForbiddenKeys are owned by dedicated manager commands and never by an overlay.
var OverlayForbiddenKeys = []string{"api", "stats", "transport"}

// ReservedOutboundTags are the generator-owned outbound tags an overlay must not redefine.
var ReservedOutboundTags = []string{"direct", "blocked"}

// ReservedInboundPorts are the ports the manager reserves for its auxiliaries.
var ReservedInboundPorts = []int{9403, 9404, 9443, 9444}

var canonicalReservedInboundTags = []string{
	"VLESS-Reality-in", "VLESS-ws-in", "VLESS-gRPC-in", "VLESS-xhttp-in", "api",
}

// CanonicalReservedInboundTags lists the inbound tags the generator (and the
// stats API inbound) own. It is the fallback when no installed config exists.
func CanonicalReservedInboundTags() []string {
	return append([]string{}, canonicalReservedInboundTags...)
}

// OverlayIssue is one schema or constraint violation at a JSON path.
type OverlayIssue struct {
	Path    string `json:"path"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// OverlayInvalidError reports schema/constraint violations (exit code 2).
type OverlayInvalidError struct {
	Issues []OverlayIssue
}

func (e *OverlayInvalidError) Error() string {
	if len(e.Issues) == 0 {
		return "overlay is invalid"
	}
	return fmt.Sprintf("overlay is invalid: %s (%s)", e.Issues[0].Message, e.Issues[0].Path)
}

// OverlayJSONError reports JSON that cannot be parsed as an overlay object (exit code 4).
type OverlayJSONError struct{ Msg string }

func (e *OverlayJSONError) Error() string { return e.Msg }

// Overlay is one parsed overlay document. Raw keeps the exact bytes so the
// overlaySha256 fingerprint always describes what the operator wrote.
type Overlay struct {
	Raw         []byte
	Doc         map[string]any
	SHA256      string
	UnknownKeys []string
}

// CompileOptions carries the context the merge needs beyond the two documents.
type CompileOptions struct {
	// AllowNonLoopback authorises an extra inbound that listens on a non-loopback address.
	AllowNonLoopback bool
	// BlockApplied reports that traffic-block rules are present in the core; the
	// overlay's routing.domainStrategy then must not override the block strategy.
	BlockApplied bool
}

// OverlayManifest is the secret-free compile record written next to config.json.
type OverlayManifest struct {
	SchemaVersion       int      `json:"schemaVersion"`
	CompiledSHA256      string   `json:"compiledSha256"`
	OverlaySHA256       string   `json:"overlaySha256"`
	ManagedInboundTags  []string `json:"managedInboundTags"`
	UserInboundTags     []string `json:"userInboundTags"`
	ManagedOutboundTags []string `json:"managedOutboundTags"`
	ReservedPorts       []int    `json:"reservedPorts"`
	CompiledAt          string   `json:"compiledAt"`
}

// MergeReport summarises one compile(core, overlay).
type MergeReport struct {
	SchemaVersion       int      `json:"schemaVersion"`
	OverlaySHA256       string   `json:"overlaySha256"`
	CompiledSHA256      string   `json:"compiledSha256"`
	UnknownKeys         []string `json:"unknownKeys"`
	Warnings            []string `json:"warnings"`
	ManagedInboundTags  []string `json:"managedInboundTags"`
	UserInboundTags     []string `json:"userInboundTags"`
	ManagedOutboundTags []string `json:"managedOutboundTags"`
	ReservedPorts       []int    `json:"reservedPorts"`
}

// ParseOverlay decodes an overlay document. It never writes anything.
func ParseOverlay(raw []byte) (*Overlay, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, &OverlayJSONError{Msg: "overlay is empty"}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, &OverlayJSONError{Msg: "overlay is not valid JSON: " + err.Error()}
	}
	if doc == nil {
		return nil, &OverlayJSONError{Msg: "overlay must be a JSON object"}
	}
	if dec.More() {
		return nil, &OverlayJSONError{Msg: "overlay has trailing data after the JSON object"}
	}
	sum := sha256.Sum256(raw)
	ov := &Overlay{Raw: append([]byte{}, raw...), Doc: doc, SHA256: hex.EncodeToString(sum[:])}
	for key := range doc {
		if !containsString(OverlayAllowedKeys, key) && !containsString(OverlayForbiddenKeys, key) {
			ov.UnknownKeys = append(ov.UnknownKeys, key)
		}
	}
	sort.Strings(ov.UnknownKeys)
	return ov, nil
}

// overlayKeysOf reports which allowed dimensions an overlay defines. It is the
// single source for the custom-dns/routing/outbounds status warnings: the
// generator's own dns/routing/outbounds sections are never "custom".
func OverlayDimensions(ov *Overlay) (dns, routing, outbounds bool) {
	if ov == nil {
		return false, false, false
	}
	_, dns = ov.Doc["dns"]
	_, routing = ov.Doc["routing"]
	_, outbounds = ov.Doc["outbounds"]
	return
}

func intFromJSON(v any) (int, bool) {
	switch t := v.(type) {
	case json.Number:
		n, err := strconv.Atoi(t.String())
		if err != nil {
			return 0, false
		}
		return n, true
	case int:
		return t, true
	case float64:
		if t != float64(int(t)) {
			return 0, false
		}
		return int(t), true
	default:
		return 0, false
	}
}

func coreShape(core map[string]any) (tags map[string]bool, ports map[int]bool, outTags map[string]bool) {
	tags = map[string]bool{}
	ports = map[int]bool{}
	outTags = map[string]bool{}
	for _, item := range asSlice(core["inbounds"]) {
		inbound := asMap(item)
		if tag := asString(inbound["tag"]); tag != "" {
			tags[tag] = true
		}
		if p, ok := intFromJSON(inbound["port"]); ok {
			ports[p] = true
		}
	}
	for _, item := range asSlice(core["outbounds"]) {
		if tag := asString(asMap(item)["tag"]); tag != "" {
			outTags[tag] = true
		}
	}
	return tags, ports, outTags
}

// ValidateOverlay checks the schema and the structural constraints against
// the core it will be merged into. It returns every issue it can find in one
// pass so a caller never has to fix one error at a time.
func ValidateOverlay(ov *Overlay, core []byte, opts CompileOptions) []OverlayIssue {
	if ov == nil {
		return []OverlayIssue{{Path: "", Code: "empty-overlay", Message: "overlay is required"}}
	}
	coreRoot, err := parseRuntime(core)
	if err != nil {
		return []OverlayIssue{{Path: "", Code: "core-invalid", Message: err.Error()}}
	}
	coreTags, corePorts, coreOutTags := coreShape(coreRoot)
	var issues []OverlayIssue
	add := func(path, code, msg string) {
		issues = append(issues, OverlayIssue{Path: path, Code: code, Message: msg})
	}
	keys := make([]string, 0, len(ov.Doc))
	for k := range ov.Doc {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		value := ov.Doc[key]
		if containsString(OverlayForbiddenKeys, key) {
			add(key, "forbidden-key", fmt.Sprintf("%q is owned by a dedicated manager command and cannot be set in an overlay", key))
			continue
		}
		if !containsString(OverlayAllowedKeys, key) {
			// Unknown keys pass through verbatim (forward compatibility with
			// future Xray fields) and are reported as unknownKeys.
			continue
		}
		switch key {
		case "dns":
			if _, ok := value.(map[string]any); !ok {
				add("dns", "invalid-type", "dns must be an object")
			}
		case "routing":
			routing, ok := value.(map[string]any)
			if !ok {
				add("routing", "invalid-type", "routing must be an object")
				continue
			}
			validateOverlayRouting(routing, add)
		case "outbounds":
			list, ok := value.([]any)
			if !ok {
				add("outbounds", "invalid-type", "outbounds must be an array")
				continue
			}
			seen := map[string]bool{}
			for i, item := range list {
				p := fmt.Sprintf("outbounds[%d]", i)
				outbound, ok := item.(map[string]any)
				if !ok {
					add(p, "invalid-type", "outbound must be an object")
					continue
				}
				tag := asString(outbound["tag"])
				if strings.TrimSpace(tag) == "" {
					add(p+".tag", "tag-required", "every outbound needs a non-empty tag")
					continue
				}
				if containsString(ReservedOutboundTags, tag) || coreOutTags[tag] {
					add(p+".tag", "reserved-tag", fmt.Sprintf("outbound tag %q is reserved by the managed core", tag))
					continue
				}
				if seen[tag] {
					add(p+".tag", "duplicate-tag", fmt.Sprintf("outbound tag %q is defined twice in the overlay", tag))
				}
				seen[tag] = true
				if protocol := asString(outbound["protocol"]); strings.TrimSpace(protocol) == "" {
					add(p+".protocol", "protocol-required", "every outbound needs a protocol")
				}
			}
		case "inbounds":
			list, ok := value.([]any)
			if !ok {
				add("inbounds", "invalid-type", "inbounds must be an array")
				continue
			}
			seen := map[string]bool{}
			ports := map[int]bool{}
			for i, item := range list {
				p := fmt.Sprintf("inbounds[%d]", i)
				inbound, ok := item.(map[string]any)
				if !ok {
					add(p, "invalid-type", "inbound must be an object")
					continue
				}
				tag := asString(inbound["tag"])
				if strings.TrimSpace(tag) == "" {
					add(p+".tag", "tag-required", "every inbound needs a non-empty tag")
				} else if coreTags[tag] || tag == "api" {
					add(p+".tag", "reserved-tag", fmt.Sprintf("inbound tag %q is reserved by the managed core", tag))
				} else if seen[tag] {
					add(p+".tag", "duplicate-tag", fmt.Sprintf("inbound tag %q is defined twice in the overlay", tag))
				} else {
					seen[tag] = true
				}
				if protocol := asString(inbound["protocol"]); strings.TrimSpace(protocol) == "" {
					add(p+".protocol", "protocol-required", "every inbound needs a protocol")
				}
				port, ok := intFromJSON(inbound["port"])
				switch {
				case !ok || port < 1 || port > 65535:
					add(p+".port", "invalid-port", "inbound port must be an integer between 1 and 65535")
				case containsInt(ReservedInboundPorts, port):
					add(p+".port", "reserved-port", fmt.Sprintf("port %d is reserved by the managed install", port))
				case corePorts[port]:
					add(p+".port", "port-conflict", fmt.Sprintf("port %d is already used by a managed inbound", port))
				case ports[port]:
					add(p+".port", "duplicate-port", fmt.Sprintf("port %d is used by another overlay inbound", port))
				default:
					ports[port] = true
				}
				listen, hasListen := inbound["listen"]
				listenStr := asString(listen)
				if !hasListen || strings.TrimSpace(listenStr) == "" {
					add(p+".listen", "listen-required", "inbound listen address must be explicit")
				} else if !isLoopback(listenStr) && !opts.AllowNonLoopback {
					add(p+".listen", "non-loopback-listen", fmt.Sprintf("listen %q is not loopback; pass --allow-non-loopback to accept it", listenStr))
				}
			}
		}
	}
	return issues
}

func containsInt(values []int, want int) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

func validateOverlayRouting(routing map[string]any, add func(path, code, msg string)) {
	if ds, ok := routing["domainStrategy"]; ok {
		if _, isStr := ds.(string); !isStr {
			add("routing.domainStrategy", "invalid-type", "routing.domainStrategy must be a string")
		}
	}
	rawRules, hasRules := routing["rules"]
	if !hasRules {
		return
	}
	rules, ok := rawRules.([]any)
	if !ok {
		add("routing.rules", "invalid-type", "routing.rules must be an array")
		return
	}
	for i, item := range rules {
		p := fmt.Sprintf("routing.rules[%d]", i)
		rule, ok := item.(map[string]any)
		if !ok {
			add(p, "invalid-type", "routing rule must be an object")
			continue
		}
		target := strings.TrimSpace(asString(rule["outboundTag"]))
		balancer := strings.TrimSpace(asString(rule["balancerTag"]))
		if target == "" && balancer == "" {
			add(p, "rule-missing-target", "routing rule must name outboundTag or balancerTag")
		}
		if i == len(rules)-1 && unconditionalBlocked(rule) {
			add(p, "unconditional-block", "the last overlay routing rule must not block everything unconditionally")
		}
	}
}

func overlayRoutingRules(ov *Overlay) []any {
	if ov == nil {
		return nil
	}
	routing, ok := ov.Doc["routing"].(map[string]any)
	if !ok {
		return nil
	}
	rules, ok := routing["rules"].([]any)
	if !ok {
		return nil
	}
	return rules
}

func isFallbackDirectRule(rule any) bool {
	m, ok := rule.(map[string]any)
	if !ok {
		return false
	}
	if asString(m["outboundTag"]) != "direct" {
		return false
	}
	if _, ok := m["inboundTag"]; !ok {
		return false
	}
	return true
}

// sortedUniqueStrings and sortedUniqueInts make every report deterministic.
func sortedUniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func sortedUniqueInts(in []int) []int {
	seen := map[int]bool{}
	out := make([]int, 0, len(in))
	for _, v := range in {
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Ints(out)
	return out
}

// CompileOverlay merges ov into core and returns the exact bytes Xray loads.
// The same core and overlay always compile to identical bytes.
func CompileOverlay(core []byte, ov *Overlay, opts CompileOptions) ([]byte, MergeReport, error) {
	report := MergeReport{
		SchemaVersion:       OverlaySchemaVersion,
		UnknownKeys:         []string{},
		Warnings:            []string{},
		ManagedInboundTags:  []string{},
		UserInboundTags:     []string{},
		ManagedOutboundTags: []string{},
		ReservedPorts:       []int{},
	}
	if ov == nil {
		sum := sha256.Sum256(core)
		report.CompiledSHA256 = hex.EncodeToString(sum[:])
		return append([]byte{}, core...), report, nil
	}
	report.OverlaySHA256 = ov.SHA256
	if issues := ValidateOverlay(ov, core, opts); len(issues) > 0 {
		return nil, report, &OverlayInvalidError{Issues: issues}
	}
	root, err := parseRuntime(core)
	if err != nil {
		return nil, report, &OverlayInvalidError{Issues: []OverlayIssue{{Path: "", Code: "core-invalid", Message: err.Error()}}}
	}
	merged := cloneJSON(root).(map[string]any)
	_, _, _ = coreShape(root)
	userInboundTags := []string{}
	userOutboundTags := []string{}

	if raw, ok := ov.Doc["dns"].(map[string]any); ok {
		dns := asMap(merged["dns"])
		if dns == nil {
			dns = map[string]any{}
		}
		for k, v := range raw {
			dns[k] = cloneJSON(v)
		}
		merged["dns"] = dns
	}

	if overRouting, ok := ov.Doc["routing"].(map[string]any); ok {
		routing := asMap(merged["routing"])
		if routing == nil {
			routing = map[string]any{}
		}
		if ds, ok := overRouting["domainStrategy"].(string); ok {
			if opts.BlockApplied {
				report.Warnings = append(report.Warnings, "overlay routing.domainStrategy ignored while traffic blocking owns the strategy")
			} else {
				routing["domainStrategy"] = ds
			}
		}
		if overRules, ok := overRouting["rules"].([]any); ok && len(overRules) > 0 {
			rules := asSlice(routing["rules"])
			if rules == nil {
				rules = []any{}
			}
			insertAt := len(rules)
			for i := len(rules) - 1; i >= 0; i-- {
				if isFallbackDirectRule(rules[i]) {
					insertAt = i
					break
				}
			}
			combined := make([]any, 0, len(rules)+len(overRules))
			combined = append(combined, rules[:insertAt]...)
			for _, rule := range overRules {
				combined = append(combined, cloneJSON(rule))
			}
			combined = append(combined, rules[insertAt:]...)
			routing["rules"] = combined
		}
		// Pass through other routing keys (balancers, etc.) verbatim.
		for k, v := range overRouting {
			if k == "domainStrategy" || k == "rules" {
				continue
			}
			routing[k] = cloneJSON(v)
		}
		merged["routing"] = routing
	}

	if overOutbounds, ok := ov.Doc["outbounds"].([]any); ok && len(overOutbounds) > 0 {
		outbounds := asSlice(merged["outbounds"])
		for _, item := range overOutbounds {
			outbounds = append(outbounds, cloneJSON(item))
			userOutboundTags = append(userOutboundTags, asString(asMap(item)["tag"]))
		}
		merged["outbounds"] = outbounds
	}

	if overInbounds, ok := ov.Doc["inbounds"].([]any); ok && len(overInbounds) > 0 {
		inbounds := asSlice(merged["inbounds"])
		for _, item := range overInbounds {
			inbounds = append(inbounds, cloneJSON(item))
			userInboundTags = append(userInboundTags, asString(asMap(item)["tag"]))
		}
		merged["inbounds"] = inbounds
	}

	replaceKeys := []string{"log", "policy", "observatory", "burstObservatory", "fakedns", "reverse", "metrics", "browserForwarder"}
	for _, key := range replaceKeys {
		value, ok := ov.Doc[key]
		if !ok {
			continue
		}
		if overMap, ok := value.(map[string]any); ok {
			if baseMap, isMap := merged[key].(map[string]any); isMap {
				for k, v := range overMap {
					baseMap[k] = cloneJSON(v)
				}
				merged[key] = baseMap
				continue
			}
		}
		merged[key] = cloneJSON(value)
	}

	for _, key := range ov.UnknownKeys {
		merged[key] = cloneJSON(ov.Doc[key])
	}

	for _, item := range asSlice(root["inbounds"]) {
		if tag := asString(asMap(item)["tag"]); tag != "" {
			report.ManagedInboundTags = append(report.ManagedInboundTags, tag)
		}
	}
	for _, item := range asSlice(root["outbounds"]) {
		if tag := asString(asMap(item)["tag"]); tag != "" {
			report.ManagedOutboundTags = append(report.ManagedOutboundTags, tag)
		}
	}
	ports := append([]int{}, ReservedInboundPorts...)
	for p := range corePortsPorts(root) {
		ports = append(ports, p)
	}
	report.ManagedInboundTags = sortedUniqueStrings(report.ManagedInboundTags)
	report.ManagedOutboundTags = sortedUniqueStrings(report.ManagedOutboundTags)
	report.UserInboundTags = sortedUniqueStrings(userInboundTags)
	report.ReservedPorts = sortedUniqueInts(ports)
	report.UnknownKeys = append([]string{}, ov.UnknownKeys...)
	report.Warnings = sortedUniqueStrings(report.Warnings)

	out := mustJSON(merged)
	sum := sha256.Sum256(out)
	report.CompiledSHA256 = hex.EncodeToString(sum[:])
	return out, report, nil
}

func corePortsPorts(root map[string]any) map[int]bool {
	ports := map[int]bool{}
	for _, item := range asSlice(root["inbounds"]) {
		if p, ok := intFromJSON(asMap(item)["port"]); ok {
			ports[p] = true
		}
	}
	return ports
}

// DiffEntry is one structural difference between two runtime configs.
type DiffEntry struct {
	Path string `json:"path"`
	Op   string `json:"op"`
	Old  any    `json:"old,omitempty"`
	New  any    `json:"new,omitempty"`
}

// DiffConfigs compares two config documents and returns leaf-level entries
// plus the sorted top-level keys that changed.
func DiffConfigs(oldRaw, newRaw []byte) ([]DiffEntry, []string, error) {
	oldRoot, err := parseRuntime(oldRaw)
	if err != nil {
		return nil, nil, err
	}
	newRoot, err := parseRuntime(newRaw)
	if err != nil {
		return nil, nil, err
	}
	entries := []DiffEntry{}
	overlayDiffValue("", oldRoot, newRoot, &entries)
	changedSet := map[string]bool{}
	for _, e := range entries {
		top := e.Path
		if i := strings.IndexAny(top, ".["); i >= 0 {
			top = top[:i]
		}
		if top != "" {
			changedSet[top] = true
		}
	}
	changed := make([]string, 0, len(changedSet))
	for k := range changedSet {
		changed = append(changed, k)
	}
	sort.Strings(changed)
	return entries, changed, nil
}

func overlayDiffValue(path string, a, b any, out *[]DiffEntry) {
	switch av := a.(type) {
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok {
			*out = append(*out, DiffEntry{Path: path, Op: "change", Old: a, New: b})
			return
		}
		keys := map[string]bool{}
		for k := range av {
			keys[k] = true
		}
		for k := range bv {
			keys[k] = true
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			child := joinPath(path, k)
			oldVal, hasOld := av[k]
			newVal, hasNew := bv[k]
			switch {
			case !hasOld:
				*out = append(*out, DiffEntry{Path: child, Op: "add", New: newVal})
			case !hasNew:
				*out = append(*out, DiffEntry{Path: child, Op: "remove", Old: oldVal})
			default:
				overlayDiffValue(child, oldVal, newVal, out)
			}
		}
	case []any:
		bv, ok := b.([]any)
		if !ok {
			*out = append(*out, DiffEntry{Path: path, Op: "change", Old: a, New: b})
			return
		}
		max := len(av)
		if len(bv) > max {
			max = len(bv)
		}
		for i := 0; i < max; i++ {
			child := fmt.Sprintf("%s[%d]", path, i)
			switch {
			case i >= len(av):
				*out = append(*out, DiffEntry{Path: child, Op: "add", New: bv[i]})
			case i >= len(bv):
				*out = append(*out, DiffEntry{Path: child, Op: "remove", Old: av[i]})
			default:
				overlayDiffValue(child, av[i], bv[i], out)
			}
		}
	default:
		if !scalarEqual(a, b) {
			*out = append(*out, DiffEntry{Path: path, Op: "change", Old: a, New: b})
		}
	}
}

// OverlayPaths reports the logical paths of the overlay artifacts.
const (
	OverlayRelPath  = "etc/idleleo/conf/xray/overlay.json"
	ManifestRelPath = "etc/idleleo/conf/xray/manifest.json"
)

// BuildCore regenerates the managed core from the live runtime config without
// applying base.Overlay. The caller compiles the (old or new) overlay on top.
// It never writes; the returned share URI is the Reality link of the core and
// is empty for non-Reality modes.
func BuildCore(raw []byte, base EditDefaults) ([]byte, string, error) {
	root, err := parseRuntime(raw)
	if err != nil {
		return nil, "", err
	}
	if base.Mode == ModeTLSDirect {
		return nil, "", fmt.Errorf("direct TLS configs are not overlay-compilable")
	}
	spec, _, err := editSpecFromRuntime(root, base)
	if err != nil {
		return nil, "", err
	}
	spec.LinkFingerprint, spec.LinkSpiderX = base.LinkFingerprint, base.LinkSpiderX
	g, err := Generate(spec)
	if err != nil {
		return nil, "", err
	}
	if merged, mergeErr := preserveAuxiliaryInbounds(raw, g.Config); mergeErr != nil {
		return nil, "", mergeErr
	} else {
		g.Config = merged
	}
	if cleaned, cleanErr := stripOverlayContributions(g.Config, base.Overlay); cleanErr != nil {
		return nil, "", cleanErr
	} else {
		g.Config = cleaned
	}
	if base.RoutingBlock != nil {
		var userRules []any
		if overlayRules := overlayRoutingRules(base.Overlay); len(overlayRules) > 0 {
			userRules = cloneJSON(overlayRules).([]any)
		} else {
			liveRules, rulesErr := RoutingRulesFromConfig(raw)
			if rulesErr != nil {
				return nil, "", rulesErr
			}
			userRules = NonOwnedRules(liveRules, base.RoutingBlock.OwnedRules)
		}
		merged, _, applyErr := ApplyRoutingBlockWithRules(g.Config, *base.RoutingBlock, userRules)
		if applyErr != nil {
			return nil, "", applyErr
		}
		g.Config = merged
	}
	if merged, mergeErr := preserveLiveClients(raw, g.Config, false, spec); mergeErr != nil {
		return nil, "", mergeErr
	} else {
		g.Config = merged
	}
	return g.Config, g.ShareURI, nil
}

// LiveReservedInboundTags lists the inbound tags actually present in a runtime
// config (managed generator tags plus the api/stats endpoint).
func LiveReservedInboundTags(raw []byte) []string {
	root, err := parseRuntime(raw)
	if err != nil {
		return []string{}
	}
	var tags []string
	for _, item := range asSlice(root["inbounds"]) {
		if tag := asString(asMap(item)["tag"]); tag != "" {
			tags = append(tags, tag)
		}
	}
	return sortedUniqueStrings(tags)
}

// stripOverlayContributions removes the previous overlay's compiled traces
// from a freshly regenerated core. preserveAuxiliaryInbounds keeps every
// non-VLESS inbound and its auxiliary routing rules, which would otherwise fold
// an earlier overlay's inbounds/rules into the core and duplicate them when the
// overlay is compiled again.
func stripOverlayContributions(core []byte, old *Overlay) ([]byte, error) {
	if old == nil {
		return core, nil
	}
	root, err := parseRuntime(core)
	if err != nil {
		return nil, err
	}
	removed := map[string]bool{}
	if overInbounds, ok := old.Doc["inbounds"].([]any); ok {
		for _, item := range overInbounds {
			if tag := asString(asMap(item)["tag"]); tag != "" {
				removed[tag] = true
			}
		}
	}
	if len(removed) > 0 {
		kept := make([]any, 0, len(asSlice(root["inbounds"])))
		for _, item := range asSlice(root["inbounds"]) {
			if removed[asString(asMap(item)["tag"])] {
				continue
			}
			kept = append(kept, item)
		}
		root["inbounds"] = kept
		if routing, ok := root["routing"].(map[string]any); ok {
			keptRules := make([]any, 0, len(asSlice(routing["rules"])))
			for _, rule := range asSlice(routing["rules"]) {
				tags := asSlice(asMap(rule)["inboundTag"])
				if len(tags) > 0 {
					onlyRemoved := true
					for _, tag := range tags {
						if !removed[asString(tag)] {
							onlyRemoved = false
							break
						}
					}
					if onlyRemoved {
						continue
					}
				}
				keptRules = append(keptRules, rule)
			}
			routing["rules"] = keptRules
		}
	}
	for _, key := range []string{"policy", "log", "observatory", "burstObservatory", "fakedns", "reverse", "metrics", "browserForwarder"} {
		if _, defined := old.Doc[key]; defined {
			delete(root, key)
		}
	}
	return mustJSON(root), nil
}
