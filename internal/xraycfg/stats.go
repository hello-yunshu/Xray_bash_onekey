package xraycfg

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// DefaultStatsListen matches Bash's loopback-only stats API endpoint.
const DefaultStatsListen = "127.0.0.1:10085"

// StatsStatus describes the traffic accounting state of a runtime config.
type StatsStatus struct {
	Enabled      bool   `json:"enabled"`
	HasAPI       bool   `json:"hasApi"`
	Listen       string `json:"listen,omitempty"`
	NeedsRepair  bool   `json:"needsRepair"`
	PolicySystem bool   `json:"policySystem"`
}

// InspectStats reports whether .stats/.api are present and whether an enabled
// config still lacks api.listen (the legacy Bash status_config shape).
func InspectStats(doc map[string]any) StatsStatus {
	st := StatsStatus{}
	if v, ok := doc["stats"]; ok && v != nil {
		st.Enabled = true
	}
	api, ok := doc["api"].(map[string]any)
	if ok {
		st.HasAPI = true
		st.Listen = statsListenOf(api["listen"])
	}
	if v, ok := doc["stats"]; ok && v != nil {
		if _, isObj := v.(map[string]any); !isObj {
			st.Enabled = false
		}
	}
	if st.Enabled && st.HasAPI && st.Listen == "" {
		st.NeedsRepair = true
	}
	if policy, ok := doc["policy"].(map[string]any); ok {
		if sys, ok := policy["system"].(map[string]any); ok {
			up, _ := sys["statsInboundUplink"].(bool)
			down, _ := sys["statsInboundDownlink"].(bool)
			st.PolicySystem = up && down
		}
	}
	return st
}

func statsListenOf(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case []any:
		for _, item := range t {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

// ValidateStatsListen enforces loopback-only IPv4/IPv6 with an explicit port.
func ValidateStatsListen(listen string) error {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("stats api.listen must be host:port: %w", err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("stats API may only listen on loopback, got %q", listen)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("stats api.listen has invalid port %q", port)
	}
	return nil
}

// EnableStats merges the Bash status_config fragment (.api/.stats/.policy)
// into doc. Existing unrelated top-level keys are preserved; a previously
// disabled stats setup is left untouched.
func EnableStats(doc map[string]any, listen string) (map[string]any, bool, error) {
	if listen == "" {
		listen = DefaultStatsListen
	}
	if err := ValidateStatsListen(listen); err != nil {
		return nil, false, err
	}
	status := InspectStats(doc)
	if status.Enabled {
		if status.NeedsRepair {
			return EnsureStatsListen(doc, listen)
		}
		if existing := statsListenOf(doc["api"]); existing != "" && existing != listen {
			return doc, false, fmt.Errorf("stats is already enabled with api.listen=%s", existing)
		}
		return doc, false, nil
	}
	if _, ok := doc["api"]; !ok || doc["api"] == nil {
		doc["api"] = map[string]any{
			"tag":      "api",
			"listen":   listen,
			"services": []any{"StatsService"},
		}
	} else if api, ok := doc["api"].(map[string]any); ok {
		if statsListenOf(api["listen"]) == "" {
			api["listen"] = listen
		}
		services, _ := api["services"].([]any)
		found := false
		for _, s := range services {
			if name, _ := s.(string); name == "StatsService" {
				found = true
			}
		}
		if !found {
			api["services"] = append(services, "StatsService")
		}
	}
	doc["stats"] = map[string]any{}
	policy, _ := doc["policy"].(map[string]any)
	if policy == nil {
		policy = map[string]any{}
	}
	levels, _ := policy["levels"].(map[string]any)
	if levels == nil {
		levels = map[string]any{}
	}
	if _, ok := levels["0"]; !ok {
		levels["0"] = map[string]any{
			"handshake": 4, "connIdle": 300, "uplinkOnly": 2, "downlinkOnly": 5,
			"statsUserUplink": false, "statsUserDownlink": false,
		}
	}
	policy["levels"] = levels
	system, _ := policy["system"].(map[string]any)
	if system == nil {
		system = map[string]any{}
	}
	system["statsInboundUplink"] = true
	system["statsInboundDownlink"] = true
	policy["system"] = system
	doc["policy"] = policy
	if doc["stats"] == nil {
		doc["stats"] = map[string]any{}
	}
	if status.HasAPI {
		// Existing api block may have a different tag: keep tag/services and
		// only add listen when it was absent.
		if api, ok := doc["api"].(map[string]any); ok && statsListenOf(api["listen"]) == "" {
			api["listen"] = listen
		}
	}
	return doc, true, nil
}

// EnsureStatsListen repairs an already-enabled config that predates api.listen.
// It is a strict no-op when stats is off or listen is already present, matching
// Bash xray_stats_listen_ensure.
func EnsureStatsListen(doc map[string]any, listen string) (map[string]any, bool, error) {
	if listen == "" {
		listen = DefaultStatsListen
	}
	if err := ValidateStatsListen(listen); err != nil {
		return nil, false, err
	}
	status := InspectStats(doc)
	if !status.Enabled {
		return doc, false, nil
	}
	if !status.HasAPI {
		return nil, false, fmt.Errorf("stats is enabled but the config has no api section")
	}
	if status.Listen != "" {
		return doc, false, nil
	}
	api, _ := doc["api"].(map[string]any)
	api["listen"] = listen
	services, _ := api["services"].([]any)
	found := false
	for _, s := range services {
		if name, _ := s.(string); name == "StatsService" {
			found = true
		}
	}
	if !found {
		api["services"] = append(services, "StatsService")
	}
	doc["api"] = api
	return doc, true, nil
}

// DisableStats removes .api/.stats/.policy exactly like Bash xray_status_add's
// disable branch. Other keys (inbounds, outbounds, routing, observatory) stay.
func DisableStats(doc map[string]any) (map[string]any, bool, error) {
	status := InspectStats(doc)
	if !status.Enabled && !status.HasAPI {
		return doc, false, nil
	}
	delete(doc, "api")
	delete(doc, "stats")
	delete(doc, "policy")
	return doc, true, nil
}

// EncodeConfigJSON marshals a config map with stable indentation.
func EncodeConfigJSON(doc map[string]any) ([]byte, error) {
	body, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(body, '\n'), nil
}
