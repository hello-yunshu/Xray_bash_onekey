package cli

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/change"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/geodata"
)

// xrayBlockGeo implements `xray block geo ...`: the GeoData inventory,
// canonical managed manifest, self-heal trigger and legacy cron cleanup.
func xrayBlockGeo(opts Options, cfg config, args []string) int {
	if len(args) == 0 || args[0] == "status" {
		rep := geodata.Status(cfg.root, "", "")
		if cfg.json {
			return writeJSON(opts, rep)
		}
		printGeoStatus(opts, rep)
		return 0
	}
	switch args[0] {
	case "manifest":
		manifest := geodata.ManagedConfig("", "")
		if cfg.json {
			return writeJSON(opts, manifest)
		}
		out, _ := json.MarshalIndent(manifest, "", "  ")
		fmt.Fprintln(opts.Out, string(out))
		return 0
	case "heal", "refresh":
		rep, err := geodata.SelfHeal(cfg.root, "", "")
		if cfg.json {
			if err != nil {
				_ = writeJSON(opts, map[string]any{"schemaVersion": 1, "ok": false, "error": err.Error(), "status": rep})
				return 1
			}
			return writeJSON(opts, map[string]any{"schemaVersion": 1, "ok": true, "status": rep})
		}
		if err != nil {
			return fail(opts, cfg, err)
		}
		fmt.Fprintf(opts.Out, "geodata state=%s assetState=%s nativeCron=%s legacyCronPresent=%t\n", rep.ConfigState, rep.AssetState, rep.NativeCron, rep.LegacyCronPresent)
		return 0
	case "cleanup-cron":
		removed, err := geodata.RemoveLegacyCronLines(cfg.root)
		if err != nil {
			return fail(opts, cfg, err)
		}
		if cfg.json {
			return writeJSON(opts, map[string]any{"schemaVersion": 1, "action": "cleanup-cron", "removed": removed})
		}
		fmt.Fprintf(opts.Out, "removed=%d\n", len(removed))
		return 0
	case "reset":
		// Re-run the idempotent self-heal after dropping only the failure
		// marker; custom config is still preserved.
		if err := geodata.ResetFailureMarker(cfg.root); err != nil {
			return fail(opts, cfg, err)
		}
		rep, err := geodata.SelfHeal(cfg.root, "", "")
		if err != nil {
			return fail(opts, cfg, err)
		}
		if cfg.json {
			return writeJSON(opts, rep)
		}
		fmt.Fprintf(opts.Out, "geodata reset state=%s assetState=%s\n", rep.ConfigState, rep.AssetState)
		return 0
	default:
		return fail(opts, cfg, &change.UsageError{Msg: "usage: idleleo xray block geo status|manifest|heal|cleanup-cron|reset"})
	}
}

func printGeoStatus(opts Options, rep geodata.StatusReport) {
	fmt.Fprintf(opts.Out, "configState=%s assetState=%s\n", rep.ConfigState, rep.AssetState)
	fmt.Fprintf(opts.Out, "configPath=%s\n", rep.ConfigPath)
	fmt.Fprintf(opts.Out, "assetDir=%s\n", rep.AssetDir)
	fmt.Fprintf(opts.Out, "nativeCron=%s legacyCronPresent=%t legacyDirPresent=%t migrationFailed=%t\n",
		rep.NativeCron, rep.LegacyCronPresent, rep.LegacyDirPresent, rep.MigrationFailed)
	if rep.MigrationReason != "" {
		fmt.Fprintf(opts.Out, "migrationReason=%s\n", rep.MigrationReason)
	}
	for _, asset := range rep.Assets {
		if asset.Exists {
			fmt.Fprintf(opts.Out, "asset=%s bytes=%d sha256=%s\n", asset.Name, asset.Bytes, asset.SHA256)
		} else {
			fmt.Fprintf(opts.Out, "asset=%s missing\n", asset.Name)
		}
	}
	if len(rep.VersionTag) > 0 {
		parts := []string{}
		for _, name := range geodata.Assets {
			if v := rep.VersionTag[name]; v != "" {
				parts = append(parts, name+"="+v)
			}
		}
		fmt.Fprintf(opts.Out, "geoVersions=%s\n", strings.Join(parts, ","))
	} else {
		fmt.Fprintln(opts.Out, "geoVersions=unknown")
	}
	fmt.Fprintf(opts.Out, "managedCron=%s managedAssets=%d\n", rep.ManagedManifest.Cron, len(rep.ManagedManifest.Assets))
}
