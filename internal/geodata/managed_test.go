package geodata

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeRuntimeConfig(t *testing.T, root, body string) string {
	t.Helper()
	p := filepath.Join(root, RuntimeConfigRel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConfigStateFourWay(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, RuntimeConfigRel)
	if got := ConfigState(p, "", ""); got != StateAbsent {
		t.Fatalf("missing config = %s, want absent", got)
	}
	writeRuntimeConfig(t, root, `{"inbounds":[]}`)
	if got := ConfigState(p, "", ""); got != StateAbsent {
		t.Fatalf("no geodata = %s, want absent", got)
	}
	writeRuntimeConfig(t, root, `{not-json`)
	if got := ConfigState(p, "", ""); got != StateInvalid {
		t.Fatalf("invalid JSON = %s, want invalid", got)
	}
	managed, _ := json.Marshal(map[string]any{"geodata": ManagedConfig("", "")})
	writeRuntimeConfig(t, root, string(managed))
	if got := ConfigState(p, "", ""); got != StateManaged {
		t.Fatalf("canonical geodata = %s, want managed", got)
	}
	writeRuntimeConfig(t, root, `{"geodata":{"cron":"0 0 * * *","assets":[]}}`)
	if got := ConfigState(p, "", ""); got != StateCustom {
		t.Fatalf("user geodata = %s, want custom", got)
	}
}

func TestManagedManifestShape(t *testing.T) {
	m := ManagedConfig("https://example.com/geo/", "")
	if m.Cron != DefaultCron || len(m.Assets) != 2 {
		t.Fatalf("unexpected manifest: %+v", m)
	}
	if m.Assets[0].URL != "https://example.com/geo/geoip.dat" || m.Assets[0].File != "geoip.dat" {
		t.Fatalf("asset[0] = %+v", m.Assets[0])
	}
	if m.Assets[1].URL != "https://example.com/geo/geosite.dat" || m.Assets[1].File != "geosite.dat" {
		t.Fatalf("asset[1] = %+v", m.Assets[1])
	}
}

func TestApplyConfigOnlyWritesWhenAbsent(t *testing.T) {
	root := t.TempDir()
	p := writeRuntimeConfig(t, root, `{"inbounds":[],"geodata":null}`)
	state, changed, err := ApplyConfig(p, "", "")
	if err != nil || !changed || state != StateManaged {
		t.Fatalf("apply absent: state=%s changed=%t err=%v", state, changed, err)
	}
	state, changed, err = ApplyConfig(p, "", "")
	if err != nil || changed || state != StateManaged {
		t.Fatalf("idempotent apply: state=%s changed=%t err=%v", state, changed, err)
	}
	customBody := `{"inbounds":[],"geodata":{"cron":"1 1 * * *","assets":[{"url":"x","file":"geoip.dat"}]}}`
	writeRuntimeConfig(t, root, customBody)
	state, changed, err = ApplyConfig(p, "", "")
	if err != nil || changed || state != StateCustom {
		t.Fatalf("custom must be preserved: state=%s changed=%t err=%v", state, changed, err)
	}
	raw, _ := os.ReadFile(p)
	if strings.TrimSpace(string(raw)) != customBody {
		t.Fatalf("custom file was rewritten: %s", raw)
	}
	writeRuntimeConfig(t, root, `{broken`)
	before, _ := os.ReadFile(p)
	state, changed, err = ApplyConfig(p, "", "")
	if err != nil || changed || state != StateInvalid {
		t.Fatalf("invalid must be preserved: state=%s changed=%t err=%v", state, changed, err)
	}
	after, _ := os.ReadFile(p)
	if string(before) != string(after) {
		t.Fatal("invalid config was modified")
	}
}

func writeCrontab(t *testing.T, root, body string) string {
	t.Helper()
	p := filepath.Join(root, "var/spool/cron/crontabs/root")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSelfHealMigratesLegacyCronAndRemovesOnlyManagedLine(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, DirRel), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, a := range Assets {
		if err := os.WriteFile(filepath.Join(root, DirRel, a), []byte("data-"+a), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeRuntimeConfig(t, root, `{"inbounds":[]}`)
	cron := writeCrontab(t, root, "0 3 * * 1 /etc/idleleo/scripts/geo_update.sh >/dev/null 2>&1\n30 4 * * * /usr/local/bin/my-backup\n")
	rep, err := SelfHeal(root, "", "")
	if err != nil {
		t.Fatalf("SelfHeal: %v", err)
	}
	if rep.ConfigState != StateManaged {
		t.Fatalf("state = %s, want managed", rep.ConfigState)
	}
	if rep.LegacyCronPresent {
		t.Fatalf("legacy cron still present: %v", rep.LegacyCronLines)
	}
	body, _ := os.ReadFile(cron)
	if strings.Contains(string(body), "geo_update.sh") {
		t.Fatalf("geo cron not removed: %s", body)
	}
	if !strings.Contains(string(body), "my-backup") {
		t.Fatalf("hand-written cron was removed: %s", body)
	}
	if err := WriteAssetManifest(root, "v1"); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join(root, DirRel))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(Assets) {
		t.Fatalf("asset dir must not receive the manifest file: %v", entries)
	}
	if _, err := os.Stat(filepath.Join(root, AssetManifestRel)); err != nil {
		t.Fatalf("asset manifest missing at %s: %v", AssetManifestRel, err)
	}
	rep = Status(root, "", "")
	if rep.AssetState != StateManaged {
		t.Fatalf("asset state = %s, want managed", rep.AssetState)
	}
}

func TestSelfHealPreservesCustomConfigAndLegacyCron(t *testing.T) {
	root := t.TempDir()
	writeRuntimeConfig(t, root, `{"geodata":{"cron":"5 5 * * *","assets":[]}}`)
	cron := writeCrontab(t, root, "0 3 * * 1 /etc/idleleo/scripts/geo_update.sh\n")
	rep, err := SelfHeal(root, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if rep.ConfigState != StateCustom || !rep.LegacyCronPresent {
		t.Fatalf("custom state/cron changed: state=%s legacyCron=%t", rep.ConfigState, rep.LegacyCronPresent)
	}
	body, _ := os.ReadFile(cron)
	if !strings.Contains(string(body), "geo_update.sh") {
		t.Fatal("custom config must not remove legacy cron")
	}
}

func TestSelfHealInvalidConfigFailsClosedWithMarker(t *testing.T) {
	root := t.TempDir()
	writeRuntimeConfig(t, root, `{not-json`)
	cron := writeCrontab(t, root, "0 3 * * 1 /etc/idleleo/scripts/geo_update.sh\n")
	_, err := SelfHeal(root, "", "")
	if err == nil {
		t.Fatal("expected invalid config failure")
	}
	if _, statErr := os.Stat(filepath.Join(root, FailureMarkerRel)); statErr != nil {
		t.Fatalf("failure marker missing: %v", statErr)
	}
	body, _ := os.ReadFile(cron)
	if !strings.Contains(string(body), "geo_update.sh") {
		t.Fatal("invalid config must retain legacy cron")
	}
	rep := Status(root, "", "")
	if !rep.MigrationFailed || rep.MigrationReason != "invalid_config" {
		t.Fatalf("status marker = %+v", rep)
	}
}

func TestSelfHealRespectsDeliberateOptOut(t *testing.T) {
	root := t.TempDir()
	p := writeRuntimeConfig(t, root, `{"inbounds":[]}`)
	rep, err := SelfHeal(root, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if rep.ConfigState != StateAbsent {
		t.Fatalf("opt-out config was changed to %s", rep.ConfigState)
	}
	raw, _ := os.ReadFile(p)
	if strings.Contains(string(raw), "geodata") {
		t.Fatalf("opt-out config modified: %s", raw)
	}
}

func TestSelfHealMigratesLegacyDirAndWritesManagedBlock(t *testing.T) {
	root := t.TempDir()
	legacy := filepath.Join(root, "usr/local/share/xray")
	if err := os.MkdirAll(legacy, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, a := range Assets {
		if err := os.WriteFile(filepath.Join(legacy, a), []byte("legacy-"+a), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p := writeRuntimeConfig(t, root, `{"inbounds":[]}`)
	rep, err := SelfHeal(root, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if rep.ConfigState != StateManaged {
		t.Fatalf("state = %s, want managed", rep.ConfigState)
	}
	if info, err := os.Lstat(legacy); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("legacy dir not linked: %v %v", info, err)
	}
	if _, err := os.Stat(filepath.Join(root, DirRel, "geoip.dat")); err != nil {
		t.Fatalf("asset not migrated: %v", err)
	}
	raw, _ := os.ReadFile(p)
	if !strings.Contains(string(raw), `"geodata"`) {
		t.Fatalf("managed block missing: %s", raw)
	}
}
