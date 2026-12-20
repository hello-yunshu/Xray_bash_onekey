package xraycfg

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// AdoptRuntime takes an existing Xray runtime config and returns a canonical
// copy that preserves every field byte-for-byte (only indentation changes).
//
// It exists so an operator can move an existing Bash-managed configuration
// under Go management without the generator silently replacing ports, paths,
// UUIDs, Reality keys or custom DNS/routing. The CLI refuses to regenerate
// over an existing config unless the operator explicitly asks for a rewrite;
// this is the safe "modify in place" entry point instead.
//
// The copy is validated before it is returned so a corrupt file cannot be
// adopted as if it were usable. Unknown/custom fields are intentionally kept.
func AdoptRuntime(raw []byte) ([]byte, error) {
	if err := RejectLegacyXTLS(raw); err != nil {
		return nil, err
	}
	var probe runtimeProbe
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("runtime config is not valid JSON: %w", err)
	}
	if len(probe.Inbounds) == 0 {
		return nil, fmt.Errorf("runtime config has no inbounds to preserve")
	}
	tags := map[string]bool{}
	ports := map[string]bool{}
	for i, ib := range probe.Inbounds {
		where := "inbound[" + strconv.Itoa(i) + "]"
		if ib.Port < 1 || ib.Port > 65535 {
			return nil, fmt.Errorf("%s port %d is outside 1-65535", where, ib.Port)
		}
		if ib.Protocol == "" {
			return nil, fmt.Errorf("%s has no protocol", where)
		}
		if ib.StreamSettings.Security != "" {
			switch ib.StreamSettings.Security {
			case "none", "tls", "reality":
			default:
				return nil, fmt.Errorf("%s has unsupported security %q", where, ib.StreamSettings.Security)
			}
		}
		if ib.Tag != "" {
			if tags[ib.Tag] {
				return nil, fmt.Errorf("duplicate inbound tag %q", ib.Tag)
			}
			tags[ib.Tag] = true
		}
		listen := ib.Listen
		if listen == "" {
			// Xray binds all interfaces when listen is omitted; record it as such
			// for the conflict check but keep the original empty value in output.
			listen = "0.0.0.0"
		}
		key := net.JoinHostPort(strings.Trim(listen, "[]"), strconv.Itoa(ib.Port))
		if ports[key] {
			return nil, fmt.Errorf("two inbounds bind %s", key)
		}
		ports[key] = true
		for _, c := range ib.Settings.Clients {
			if c.ID != "" && !validUUID(c.ID) {
				return nil, fmt.Errorf("%s client id is not an RFC4122 UUID", where)
			}
		}
		if rs := ib.StreamSettings.RealitySettings; rs != nil {
			for _, pk := range []string{rs.PrivateKey, rs.Settings.PrivateKey} {
				if pk == "" {
					continue
				}
				rawKey, err := base64.RawURLEncoding.DecodeString(pk)
				if err != nil || len(rawKey) != 32 {
					return nil, fmt.Errorf("%s reality privateKey is not 32-byte base64url", where)
				}
			}
			for _, sid := range rs.ShortIDs {
				if !validShortID(sid) {
					return nil, fmt.Errorf("%s reality shortId %q is invalid", where, sid)
				}
			}
		}
	}
	// json.Indent keeps key order and every value exactly as written; unlike
	// unmarshal/marshal it cannot drop or normalize unknown custom fields.
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "", "  "); err != nil {
		return nil, fmt.Errorf("reindent runtime config: %w", err)
	}
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}

type runtimeProbe struct {
	Inbounds []struct {
		Port     int    `json:"port"`
		Listen   string `json:"listen"`
		Protocol string `json:"protocol"`
		Tag      string `json:"tag"`
		Settings struct {
			Clients []struct {
				ID string `json:"id"`
			} `json:"clients"`
		} `json:"settings"`
		StreamSettings struct {
			Network         string `json:"network"`
			Security        string `json:"security"`
			RealitySettings *struct {
				PrivateKey string   `json:"privateKey"`
				ShortIDs   []string `json:"shortIds"`
				Settings   struct {
					PrivateKey string `json:"privateKey"`
				} `json:"settings"`
			} `json:"realitySettings"`
		} `json:"streamSettings"`
	} `json:"inbounds"`
}

// RejectLegacyXTLS refuses configs that still depend on XTLS fields removed by
// Xray 26.x. Adopting them would only fail later at service start, so the error
// names the failed step, cause, impact and next step.
func RejectLegacyXTLS(raw []byte) error {
	var doc struct {
		Inbounds []struct {
			StreamSettings struct {
				Security string `json:"security"`
				Network  string `json:"network"`
				XTLS     any    `json:"xtlsSettings"`
				External any    `json:"externalProxy"`
			} `json:"streamSettings"`
			Flow     string `json:"flow"`
			Settings struct {
				Clients []struct {
					Flow string `json:"flow"`
				} `json:"clients"`
			} `json:"settings"`
		} `json:"inbounds"`
		XTLS any `json:"xtlsSettings"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil // AdoptRuntime reports the JSON error itself.
	}
	var hit string
	if doc.XTLS != nil {
		hit = "top-level xtlsSettings"
	}
	for i, ib := range doc.Inbounds {
		if hit != "" {
			break
		}
		if ib.StreamSettings.Security == "xtls" || ib.StreamSettings.XTLS != nil {
			hit = "inbound[" + strconv.Itoa(i) + "] xtls stream settings"
		} else if strings.HasPrefix(ib.StreamSettings.Network, "xtls") || isRemovedXTLSFlow(ib.Flow) {
			hit = "inbound[" + strconv.Itoa(i) + "] xtls flow"
		}
		for _, c := range ib.Settings.Clients {
			if hit == "" && isRemovedXTLSFlow(c.Flow) {
				hit = "inbound[" + strconv.Itoa(i) + "] client flow " + c.Flow
			}
		}
	}
	if hit == "" {
		return nil
	}
	return fmt.Errorf("existing config uses legacy XTLS settings (%s); this manager cannot adopt it. Cause: XTLS was removed in Xray 26.x. Impact: nothing was changed. Next step: uninstall the old XTLS stack and reinstall with 'idleleo xray install --mode reality' or '--mode tls'", hit)
}

// isRemovedXTLSFlow distinguishes legacy XTLS flows removed in Xray 26.x from
// the still-supported VLESS Reality vision flow.
func isRemovedXTLSFlow(flow string) bool {
	return strings.HasPrefix(flow, "xtls") && flow != "xtls-rprx-vision" && flow != "xtls-rprx-vision-udp443"
}

// EnsureMinClientVer adds the Bash-compatible Reality minClientVer default
// (1.0.0) to clients that lack it, without overwriting an existing value.
// It edits JSON only when a change is required and reports whether it did.
func EnsureMinClientVer(raw []byte) ([]byte, bool, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return raw, false, fmt.Errorf("runtime config is not valid JSON: %w", err)
	}
	inbounds, _ := doc["inbounds"].([]any)
	changed := false
	for _, item := range inbounds {
		ib, ok := item.(map[string]any)
		if !ok {
			continue
		}
		stream, _ := ib["streamSettings"].(map[string]any)
		sec, _ := stream["security"].(string)
		if stream == nil || sec != "reality" {
			continue
		}
		settings, _ := ib["settings"].(map[string]any)
		clients, _ := settings["clients"].([]any)
		for _, citem := range clients {
			client, ok := citem.(map[string]any)
			if !ok {
				continue
			}
			if existing, present := client["minClientVer"]; present {
				if text, _ := existing.(string); text != "" {
					continue
				}
			}
			client["minClientVer"] = "1.0.0"
			changed = true
		}
		// Keep the existing field order when nothing else changed; marshaling
		// canonicalizes key order only for configs that actually need repair.
	}
	if !changed {
		return raw, false, nil
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return raw, false, err
	}
	return append(out, '\n'), true, nil
}
