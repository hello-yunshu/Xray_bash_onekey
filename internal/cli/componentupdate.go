package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/componentupdate"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/nginx"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/schedule"
)

// manualNginxTestedVersion resolves the layer-2 rollback target for a manual
// `update nginx`. The scheduled path already does this; without it a failed
// manual upgrade would skip layer 2 and stop the service instead of restoring
// the last known-good build. A short timeout keeps an offline host on layers
// 1/3 without delaying the update indefinitely. The versions metadata source
// follows the persisted channel, matching the automatic-update path (B-R2).
func manualNginxTestedVersion(ctx context.Context, root string, rest []string) (version, source string) {
	version = strings.TrimSpace(flagValue(rest, "--tested-version"))
	source = strings.TrimSpace(flagValue(rest, "--tested-manifest-url"))
	if version != "" || source != "" {
		return version, source
	}
	opts := nginx.Options{}
	if ch, chErr := componentupdate.LoadChannel(root); chErr == nil {
		if versionsURL := ch.VersionsURLFor(componentupdate.KindNginx); versionsURL != "" {
			opts.VersionsURLs = []string{versionsURL}
		}
	}
	fetchCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	versions, err := nginx.FetchVersions(fetchCtx, opts)
	if err != nil {
		return "", ""
	}
	return strings.TrimSpace(versions.NginxBuildTestedVersion), ""
}

// componentUpdateCommand upgrades the managed Xray or Nginx artifact.
func componentUpdateCommand(ctx context.Context, opts Options, cfg config, component string, rest []string) int {
	manifest := flagValue(rest, "--manifest")
	if manifest == "" {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.component.update.manifestRequired"))
		return 2
	}
	spec := componentupdate.Spec{
		Root:                 cfg.root,
		Component:            component,
		ManifestSource:       manifest,
		AllowContainerWrites: hasFlag(rest, "--container"),
		NoRestart:            hasFlag(rest, "--no-restart"),
	}
	if component == componentupdate.KindNginx {
		spec.TestedVersion, spec.TestedManifestSource = manualNginxTestedVersion(ctx, cfg.root, rest)
	}
	report, err := componentupdate.Apply(ctx, spec)
	if err != nil {
		if cfg.json {
			_ = writeJSONNoExit(opts.Out, report)
		}
		switch {
		case errors.Is(err, componentupdate.ErrDowngrade):
			fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "cli.component.update.errorSummary"), component, err.Error())
			return 4
		case errors.Is(err, componentupdate.ErrDigestMismatch):
			fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "cli.component.update.errorSummary"), component, err.Error())
			return 5
		case errors.Is(err, componentupdate.ErrHealth):
			fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "cli.component.update.errorSummary"), component, err.Error())
			return 6
		case errors.Is(err, componentupdate.ErrRollback):
			fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "cli.component.update.errorSummary"), component, err.Error())
			return 10
		case errors.Is(err, componentupdate.ErrManifest), errors.Is(err, componentupdate.ErrComponentMismatch):
			fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "cli.component.update.errorSummary"), component, err.Error())
			return 3
		default:
			return fail(opts, cfg, err)
		}
	}
	if clearErr := schedule.ClearComponentFailure(cfg.root, component); clearErr != nil {
		report.Warnings = append(report.Warnings, "clear auto-update failure record: "+clearErr.Error())
	}
	if cfg.json {
		return writeJSON(opts, report)
	}
	fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "cli.component.update.applied", component))
	fmt.Fprintf(opts.Out, "component=%s action=%s %s -> %s\n",
		report.Component, report.Action, report.PreviousVersion, report.NewVersion)
	fmt.Fprintf(opts.Out, "sha256=%s size=%d verified=%t health=%t restarted=%t rolledBack=%t\n",
		report.SHA256, report.SizeBytes, report.Verified, report.Health, report.Restarted, report.RolledBack)
	if report.BackupPath != "" {
		fmt.Fprintf(opts.Out, "backup=%s\n", report.BackupPath)
	}
	for _, w := range report.Warnings {
		fmt.Fprintf(opts.Out, "warning=%s\n", w)
	}
	return 0
}

// updatePreflightCommand qualifies a candidate without activating it.
func updatePreflightCommand(ctx context.Context, opts Options, cfg config, rest []string) int {
	component := strings.ToLower(flagValue(rest, "--component"))
	manifest := flagValue(rest, "--manifest")
	if (component != componentupdate.KindXray && component != componentupdate.KindNginx) || manifest == "" {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.component.update.preflightRequired"))
		return 2
	}
	report, err := componentupdate.Preflight(ctx, componentupdate.Spec{
		Root:           cfg.root,
		Component:      component,
		ManifestSource: manifest,
	})
	if err != nil {
		if cfg.json {
			_ = writeJSONNoExit(opts.Out, report)
		}
		switch {
		case errors.Is(err, componentupdate.ErrDowngrade):
			fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "cli.component.update.errorSummary"), component, err.Error())
			return 4
		case errors.Is(err, componentupdate.ErrDigestMismatch):
			fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "cli.component.update.errorSummary"), component, err.Error())
			return 5
		case errors.Is(err, componentupdate.ErrArtifact), errors.Is(err, componentupdate.ErrConfig):
			fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "cli.component.update.errorSummary"), component, err.Error())
			return 7
		case errors.Is(err, componentupdate.ErrManifest), errors.Is(err, componentupdate.ErrComponentMismatch):
			fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "cli.component.update.errorSummary"), component, err.Error())
			return 3
		default:
			return fail(opts, cfg, err)
		}
	}
	if cfg.json {
		return writeJSON(opts, report)
	}
	fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "cli.component.update.preflightSummary", component))
	fmt.Fprintf(opts.Out, "component=%s action=%s %s -> %s compatible=%t readiness=%s\n",
		report.Component, report.Action, report.PreviousVersion, report.CandidateVersion,
		report.Compatible, report.Readiness)
	fmt.Fprintf(opts.Out, "sha256=%s size=%d verified=%t\n",
		report.SHA256, report.SizeBytes, report.DigestVerified)
	for _, level := range report.Levels {
		fmt.Fprintf(opts.Out, "%-15s %-9s %s\n", level.Name, strings.ToUpper(level.Status), level.Detail)
	}
	return 0
}
