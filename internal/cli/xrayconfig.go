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
	dryRun := hasFlag(args, "--dry-run")
	// The --yes gate runs before any file is read or written and regardless of
	// TTY; --dry-run stays a read-only preview. Rebaseline enforces the same gate.
	if !dryRun && !hasFlag(args, "--yes") {
		return fail(opts, cfg, &change.UsageError{Msg: "--yes is required to apply an overlay: show the diff to the user, get explicit confirmation, then re-run with --yes (or add --dry-run to preview)"})
	}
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
	if !hasFlag(args, "--yes") {
		return fail(opts, cfg, &change.UsageError{Msg: "--yes is required to rebaseline: confirm with the user that the current config.json becomes the new baseline, then re-run with --accept --yes"})
	}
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
// every command path, its flags with types, whether it mutates state, the global
// flags, the exit codes and the paths/reserved names of the overlay contract.
func capabilitiesCommand(opts Options, cfg config) int {
	paths, err := host.NewPaths(cfg.root)
	if err != nil {
		return fail(opts, cfg, err)
	}
	type capabilityFlag struct {
		Name string `json:"name"`
		Type string `json:"type"`
	}
	type command struct {
		Path           string           `json:"path"`
		Flags          []capabilityFlag `json:"flags"`
		Mutating       bool             `json:"mutating"`
		SupportsJSON   bool             `json:"supportsJson"`
		SupportsDryRun bool             `json:"supportsDryRun"`
	}
	type binaryInfo struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	type mergeRules struct {
		RoutingRules string `json:"routing.rules"`
		Outbounds    string `json:"outbounds"`
		Inbounds     string `json:"inbounds"`
		DNS          string `json:"dns"`
	}
	type configInfo struct {
		ConfigPath           string     `json:"configPath"`
		OverlayPath          string     `json:"overlayPath"`
		ManifestPath         string     `json:"manifestPath"`
		MetadataPath         string     `json:"metadataPath"`
		Ownership            string     `json:"ownership"`
		AllowedKeys          []string   `json:"allowedKeys"`
		ForbiddenKeys        []string   `json:"forbiddenKeys"`
		ReservedInboundTags  []string   `json:"reservedInboundTags"`
		ReservedOutboundTags []string   `json:"reservedOutboundTags"`
		ReservedPorts        []int      `json:"reservedPorts"`
		MergeRules           mergeRules `json:"mergeRules"`
		OverlaySchemaVersion int        `json:"overlaySchemaVersion"`
	}
	commands := make([]command, 0, len(commandFlags)+2)
	names := make([]string, 0, len(commandFlags))
	for path := range commandFlags {
		names = append(names, path)
	}
	sort.Strings(names)
	for _, path := range names {
		spec := commandFlags[path]
		// commandFlags is a whitelist, so a spec may repeat a shared flag
		// (backup recover and a few update/reinstall paths list --json twice).
		// The contract reports each flag once, typed and sorted by name.
		seen := map[string]string{}
		for _, v := range spec.values {
			if _, ok := seen[v]; !ok {
				seen[v] = "value"
			}
		}
		for _, b := range spec.bools {
			if _, ok := seen[b]; !ok {
				seen[b] = "bool"
			}
		}
		flagNames := make([]string, 0, len(seen))
		for name := range seen {
			flagNames = append(flagNames, name)
		}
		sort.Strings(flagNames)
		flags := make([]capabilityFlag, 0, len(flagNames))
		for _, name := range flagNames {
			flags = append(flags, capabilityFlag{Name: name, Type: seen[name]})
		}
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
		commands = append(commands, command{Path: meta, Flags: []capabilityFlag{}, Mutating: false, SupportsJSON: false})
	}
	sort.SliceStable(commands, func(i, j int) bool { return commands[i].Path < commands[j].Path })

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

	// Reserved names come from the managed core only. User inbounds declared in
	// overlay.json are subtracted from the live config, so an applied overlay's
	// tag/port never turns into a reserved name that would block a later edit.
	var liveTags []string
	var livePorts []int
	hasLive := false
	if raw, readErr := os.ReadFile(cfgPath); readErr == nil {
		var doc struct {
			Inbounds []struct {
				Tag  string `json:"tag"`
				Port int    `json:"port"`
			} `json:"inbounds"`
		}
		if json.Unmarshal(raw, &doc) == nil {
			hasLive = true
			for _, in := range doc.Inbounds {
				if in.Tag != "" {
					liveTags = append(liveTags, in.Tag)
				}
				if in.Port > 0 {
					livePorts = append(livePorts, in.Port)
				}
			}
		}
	}
	overlayTags := map[string]bool{}
	overlayPorts := map[int]bool{}
	if raw, readErr := os.ReadFile(overlayPath); readErr == nil {
		if ov, parseErr := xraycfg.ParseOverlay(raw); parseErr == nil {
			if items, ok := ov.Doc["inbounds"].([]any); ok {
				for _, item := range items {
					entry, ok := item.(map[string]any)
					if !ok {
						continue
					}
					if tag, ok := entry["tag"].(string); ok && tag != "" {
						overlayTags[tag] = true
					}
					switch port := entry["port"].(type) {
					case json.Number:
						if n, err := port.Int64(); err == nil && n > 0 {
							overlayPorts[int(n)] = true
						}
					case float64:
						if port > 0 {
							overlayPorts[int(port)] = true
						}
					}
				}
			}
		}
	}
	reserved := xraycfg.CanonicalReservedInboundTags()
	if hasLive {
		tags := make([]string, 0, len(liveTags)+1)
		for _, tag := range liveTags {
			if overlayTags[tag] || containsString(tags, tag) {
				continue
			}
			tags = append(tags, tag)
		}
		// The stats API inbound is reserved even when stats is currently off.
		if !containsString(tags, "api") {
			tags = append(tags, "api")
		}
		sort.Strings(tags)
		reserved = tags
	}
	ports := append([]int{}, xraycfg.ReservedInboundPorts...)
	if hasLive {
		for _, port := range livePorts {
			if port > 0 && !overlayPorts[port] {
				ports = append(ports, port)
			}
		}
	}
	sort.Ints(ports)
	ports = uniqueInts(ports)

	report := map[string]any{
		"schemaVersion": 1,
		"binary":        binaryInfo{Name: "idleleo", Version: CurrentVersion()},
		"commands":      commands,
		"globalFlags": []capabilityFlag{
			{Name: "root", Type: "value"},
			{Name: "lang", Type: "value"},
			{Name: "json", Type: "bool"},
		},
		"exitCodes": map[string]string{
			"0": "ok", "1": "error", "2": "usage-or-unconfirmed", "3": "not-found",
			"4": "corrupt", "5": "schema-too-new", "6": "permission",
			"7": "conflict-drift-or-managed-violation", "8": "validation-failed",
			"9": "service-failed", "10": "recovery-failed", "12": "unsupported",
			"13": "io-error",
		},
		"config": configInfo{
			ConfigPath:           cfgPath,
			OverlayPath:          overlayPath,
			ManifestPath:         manifestPath,
			MetadataPath:         metaPath,
			Ownership:            ownership,
			AllowedKeys:          append([]string{}, xraycfg.OverlayAllowedKeys...),
			ForbiddenKeys:        append([]string{}, xraycfg.OverlayForbiddenKeys...),
			ReservedInboundTags:  reserved,
			ReservedOutboundTags: append([]string{}, xraycfg.ReservedOutboundTags...),
			ReservedPorts:        ports,
			MergeRules: mergeRules{
				RoutingRules: "append-before-fallback",
				Outbounds:    "append",
				Inbounds:     "append",
				DNS:          "shallow-merge",
			},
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
