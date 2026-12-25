package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/change"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/deploy"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/runtime"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

// readOverlayInput resolves --file <path|-> into raw bytes. It never writes.
func readOverlayInput(args []string, in io.Reader) ([]byte, error) {
	file := strings.TrimSpace(flagValue(args, "--file"))
	if file == "" {
		return nil, &change.UsageError{Msg: "--file <overlay.json|-> is required"}
	}
	if file == "-" {
		raw, err := io.ReadAll(io.LimitReader(in, 4<<20))
		if err != nil {
			return nil, &change.IOError{Msg: "read overlay from stdin: " + err.Error()}
		}
		return raw, nil
	}
	info, err := os.Stat(file)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, &change.UsageError{Msg: "overlay file does not exist: " + file}
		}
		return nil, store.ClassifyOS("overlay read", err)
	}
	if !info.Mode().IsRegular() {
		return nil, &change.UsageError{Msg: "overlay file is not a regular file: " + file}
	}
	if info.Size() > 4<<20 {
		return nil, &change.UsageError{Msg: "overlay file exceeds the 4 MiB limit"}
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, store.ClassifyOS("overlay read", err)
	}
	return raw, nil
}

// overlayCheckFail maps an OverlayCheckError onto the documented exit codes.
func overlayCheckFail(opts Options, cfg config, err error) int {
	var ce *deploy.OverlayCheckError
	if errors.As(err, &ce) {
		switch ce.Kind {
		case "json":
			return fail(opts, cfg, store.New(store.KindCorrupt, ce.Msg, nil))
		case "invalid":
			return fail(opts, cfg, &change.UsageError{Msg: ce.Msg})
		case "validation":
			return fail(opts, cfg, &runtime.ValidationError{ExitCode: 1, Output: ce.Msg})
		case "permission":
			return fail(opts, cfg, store.New(store.KindPermission, ce.Msg, nil))
		}
	}
	return fail(opts, cfg, err)
}

func xrayConfigValidate(ctx context.Context, opts Options, cfg config, args []string) int {
	raw, err := readOverlayInput(args, opts.In)
	if err != nil {
		return overlayCheckFail(opts, cfg, err)
	}
	report, err := deploy.ValidateOverlayFile(ctx, cfg.root, flagValue(args, "--path"), raw, hasFlag(args, "--allow-non-loopback"))
	cfg.json = cfg.json || hasFlag(args, "--json")
	if cfg.json {
		if rc := writeJSON(opts, report); rc != 0 {
			return rc
		}
	} else {
		fmt.Fprintf(opts.Out, "%s=%t %s=%d %s=%d\n", "valid", report.Valid, "errors", len(report.Errors), "warnings", len(report.Warnings))
		for _, issue := range report.Errors {
			fmt.Fprintf(opts.Out, "%s: %s (%s)\n", issue.Code, issue.Message, issue.Path)
		}
		for _, warning := range report.Warnings {
			fmt.Fprintf(opts.Out, "%s: %s\n", "warning", warning)
		}
	}
	if err != nil {
		return overlayCheckFail(opts, cfg, err)
	}
	return 0
}

func xrayConfigDiff(ctx context.Context, opts Options, cfg config, args []string) int {
	raw, err := readOverlayInput(args, opts.In)
	if err != nil {
		return overlayCheckFail(opts, cfg, err)
	}
	report, err := deploy.DiffOverlayFile(ctx, cfg.root, flagValue(args, "--path"), raw, hasFlag(args, "--allow-non-loopback"))
	cfg.json = cfg.json || hasFlag(args, "--json")
	if err != nil {
		return overlayCheckFail(opts, cfg, err)
	}
	if cfg.json {
		return writeJSON(opts, report)
	}
	fmt.Fprintf(opts.Out, "%s=%s %s=%s\n", "old", report.OldSHA256, "new", report.NewSHA256)
	fmt.Fprintf(opts.Out, "%s=%t %s=%t %s=%t\n", "changed", len(report.Changed) > 0, "restart", report.Restart, "disconnect", report.Disconnect)
	for _, entry := range report.Entries {
		fmt.Fprintf(opts.Out, "%s %s\n", entry.Op, entry.Path)
	}
	return 0
}

func xrayConfigApply(ctx context.Context, opts Options, cfg config, args []string) int {
	file := strings.TrimSpace(flagValue(args, "--file"))
	fromOverlay := hasFlag(args, "--from-overlay")
	if file != "" && fromOverlay {
		return fail(opts, cfg, &change.UsageError{Msg: "--file and --from-overlay are mutually exclusive"})
	}
	if file == "" && !fromOverlay {
		return fail(opts, cfg, &change.UsageError{Msg: "xray config apply needs --file <overlay.json|-> or --from-overlay"})
	}
	var raw []byte
	var err error
	if file != "" {
		raw, err = readOverlayInput(args, opts.In)
		if err != nil {
			return overlayCheckFail(opts, cfg, err)
		}
	}
	spec := deploy.ConfigApplySpec{
		Root:                 cfg.root,
		ConfigPath:           flagValue(args, "--path"),
		Overlay:              raw,
		OverlayName:          file,
		FromOverlay:          fromOverlay,
		DryRun:               hasFlag(args, "--dry-run"),
		NoRestart:            hasFlag(args, "--no-restart"),
		NoProbe:              hasFlag(args, "--no-probe"),
		AllowNonLoopback:     hasFlag(args, "--allow-non-loopback"),
		AllowContainerWrites: hasFlag(args, "--container"),
	}
	report, err := deploy.ApplyOverlay(ctx, spec)
	cfg.json = cfg.json || hasFlag(args, "--json")
	if err != nil {
		if cfg.json {
			_ = writeJSON(opts, report)
		}
		return overlayCheckFail(opts, cfg, err)
	}
	if cfg.json {
		return writeJSON(opts, report)
	}
	fmt.Fprintf(opts.Out, "%s=%t %s=%t %s=%s\n", "applied", report.Applied, "dryRun", report.DryRun, "probe", report.Probe)
	fmt.Fprintf(opts.Out, "%s=%s %s=%s\n", "old", report.OldSHA256, "new", report.NewSHA256)
	for _, warning := range report.Warnings {
		fmt.Fprintf(opts.Out, "%s: %s\n", "warning", warning)
	}
	return 0
}

func xrayConfigRebaseline(ctx context.Context, opts Options, cfg config, args []string) int {
	report, err := deploy.Rebaseline(ctx, deploy.RebaselineSpec{
		Root:                 cfg.root,
		ConfigPath:           flagValue(args, "--path"),
		Accept:               hasFlag(args, "--accept"),
		Reason:               flagValue(args, "--reason"),
		NoCheck:              hasFlag(args, "--no-check"),
		AllowContainerWrites: hasFlag(args, "--container"),
	})
	cfg.json = cfg.json || hasFlag(args, "--json")
	if err != nil {
		if cfg.json {
			_ = writeJSON(opts, report)
		}
		return overlayCheckFail(opts, cfg, err)
	}
	if cfg.json {
		return writeJSON(opts, report)
	}
	fmt.Fprintf(opts.Out, "%s=%t %s=%s %s=%s\n", "rebaselined", report.Rebaselined, "old", report.OldSHA256, "new", report.NewSHA256)
	for _, p := range report.ManagedDiff {
		fmt.Fprintf(opts.Out, "%s %s\n", "managed-diff", p)
	}
	return 0
}

func xrayConfigOverlayShow(opts Options, cfg config, args []string) int {
	report, err := deploy.OverlayShow(cfg.root, flagValue(args, "--path"))
	if err != nil {
		return overlayCheckFail(opts, cfg, err)
	}
	cfg.json = cfg.json || hasFlag(args, "--json")
	if cfg.json {
		return writeJSON(opts, report)
	}
	fmt.Fprintf(opts.Out, "%s=%s %s=%t %s=%t\n", "path", report.Path, "present", report.Present, "pending", report.Pending)
	if report.SHA256 != "" {
		fmt.Fprintf(opts.Out, "%s=%s\n", "sha256", report.SHA256)
	}
	for _, warning := range report.Warnings {
		fmt.Fprintf(opts.Out, "%s: %s\n", "warning", warning)
	}
	return 0
}

// capabilitiesCommand prints the machine-readable description of this binary:
// every command path, its flags, whether it mutates state, the global flags,
// the exit codes and the paths/reserved names of the overlay contract.
func capabilitiesCommand(opts Options, cfg config) int {
	paths, err := host.NewPaths(cfg.root)
	if err != nil {
		return fail(opts, cfg, err)
	}
	type command struct {
		Path           string   `json:"path"`
		Flags          []string `json:"flags"`
		Mutating       bool     `json:"mutating"`
		SupportsJSON   bool     `json:"supportsJson"`
		SupportsDryRun bool     `json:"supportsDryRun"`
	}
	commands := make([]command, 0, len(commandFlags)+2)
	names := make([]string, 0, len(commandFlags))
	for path := range commandFlags {
		names = append(names, path)
	}
	sort.Strings(names)
	for _, path := range names {
		spec := commandFlags[path]
		flags := make([]string, 0, len(spec.values)+len(spec.bools))
		for _, v := range spec.values {
			flags = append(flags, "--"+v+" VALUE")
		}
		for _, b := range spec.bools {
			flags = append(flags, "--"+b)
		}
		sort.Strings(flags)
		words := strings.Fields(path)
		mutating := false
		if len(words) > 0 {
			mutating = isMutatingInvocation(words[0], words[1:])
		}
		commands = append(commands, command{
			Path:           path,
			Flags:          flags,
			Mutating:       mutating,
			SupportsJSON:   true,
			SupportsDryRun: containsString(spec.bools, "dry-run"),
		})
	}
	for _, meta := range []string{"help", "version"} {
		commands = append(commands, command{Path: meta, Flags: []string{}, Mutating: false, SupportsJSON: true})
	}
	sort.SliceStable(commands, func(i, j int) bool { return commands[i].Path < commands[j].Path })

	type configInfo struct {
		RuntimeConfig        string   `json:"runtimeConfig"`
		OverlayFile          string   `json:"overlayFile"`
		ManifestFile         string   `json:"manifestFile"`
		MetadataFile         string   `json:"metadataFile"`
		Ownership            string   `json:"ownership"`
		ReservedInboundTags  []string `json:"reservedInboundTags"`
		ReservedOutboundTags []string `json:"reservedOutboundTags"`
		ReservedPorts        []int    `json:"reservedPorts"`
		AllowedKeys          []string `json:"allowedKeys"`
		ForbiddenKeys        []string `json:"forbiddenKeys"`
		OverlaySchemaVersion int      `json:"overlaySchemaVersion"`
	}
	// Logical absolute paths: capabilities is read-only introspection and must
	// answer even before the install directories exist.
	cfgPath := filepath.Join(paths.Root, paths.RuntimeConfig())
	overlayPath := filepath.Join(paths.Root, paths.RuntimeOverlay())
	manifestPath := filepath.Join(paths.Root, paths.RuntimeManifest())
	metaPath := filepath.Join(paths.Root, paths.ManagerMetadata())
	ownership := "managed"
	if meta, _, metaErr := store.LoadMetadata(paths); metaErr == nil && meta.ConfigOwnership == "manual" {
		ownership = "manual"
	}
	reserved := xraycfg.CanonicalReservedInboundTags()
	if raw, readErr := os.ReadFile(cfgPath); readErr == nil {
		if live := xraycfg.LiveReservedInboundTags(raw); len(live) > 0 {
			reserved = live
			// The stats API inbound is reserved even when stats is currently off.
			reserved = append(reserved, "api")
			sort.Strings(reserved)
			reserved = dedupeStrings(reserved)
		}
	}
	ports := append([]int{}, xraycfg.ReservedInboundPorts...)
	if raw, readErr := os.ReadFile(cfgPath); readErr == nil {
		var doc struct {
			Inbounds []struct {
				Port int `json:"port"`
			} `json:"inbounds"`
		}
		if json.Unmarshal(raw, &doc) == nil {
			for _, in := range doc.Inbounds {
				if in.Port > 0 {
					ports = append(ports, in.Port)
				}
			}
		}
	}
	sort.Ints(ports)
	ports = uniqueInts(ports)
	report := map[string]any{
		"schemaVersion": 1,
		"binary":        "idleleo",
		"version":       CurrentVersion(),
		"commands":      commands,
		"globalFlags":   []string{"--root VALUE", "--lang VALUE", "--json", "--help", "--version"},
		"exitCodes": map[string]int{
			"ok": 0, "usage": 2, "notFound": 3, "corrupt": 4, "permission": 6,
			"locked": 7, "conflict": 7, "validation": 8, "service": 9, "rollback": 10,
		},
		"config": configInfo{
			RuntimeConfig:        cfgPath,
			OverlayFile:          overlayPath,
			ManifestFile:         manifestPath,
			MetadataFile:         metaPath,
			Ownership:            ownership,
			ReservedInboundTags:  reserved,
			ReservedOutboundTags: append([]string{}, xraycfg.ReservedOutboundTags...),
			ReservedPorts:        ports,
			AllowedKeys:          append([]string{}, xraycfg.OverlayAllowedKeys...),
			ForbiddenKeys:        append([]string{}, xraycfg.OverlayForbiddenKeys...),
			OverlaySchemaVersion: xraycfg.OverlaySchemaVersion,
		},
	}
	return writeJSON(opts, report)
}

func dedupeStrings(in []string) []string {
	out := in[:0]
	last := ""
	for i, v := range in {
		if i == 0 || v != last {
			out = append(out, v)
			last = v
		}
	}
	return out
}

func uniqueInts(in []int) []int {
	out := in[:0]
	last := -1
	for _, v := range in {
		if v != last {
			out = append(out, v)
			last = v
		}
	}
	return out
}
