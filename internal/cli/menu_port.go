package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

// menuPortResult is what one public-port attempt actually produced. It keeps
// the state, the bounded detail the core reported and whether re-selecting a
// port is a legitimate next step.
type menuPortResult struct {
	oldPort   string
	newPort   string
	state     string
	detail    []menuRow
	retryable bool
}

// menuPublicPortTask owns the port-change task loop so a rejected port can be
// retried and the execution detail can be opened without losing the result.
func menuPublicPortTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, data menuDailyData) {
	var result menuPortResult
	have := false
	for {
		if !have {
			next, ok := menuPublicPortAttempt(ctx, scanner, opts, cfg, data)
			if !ok {
				return
			}
			result, have = next, true
		}
		action := menuShowPublicPortResult(ctx, scanner, opts, cfg, result)
		switch action {
		case "1":
			if !result.retryable {
				return
			}
			have = false
			if fresh, ok := menuRefreshPortData(ctx, cfg); ok {
				data = fresh
			}
		case "2":
			menuDetailPage(ctx, scanner, opts, cfg, "menu.result.details", result.detail)
		default:
			return
		}
	}
}

// menuRefreshPortData re-reads the bounded snapshot so a retry after a failed
// change starts from the current public port instead of a stale one.
func menuRefreshPortData(ctx context.Context, cfg config) (menuDailyData, bool) {
	fresh := readMenuDailyData(ctx, cfg.root, cfg.lang)
	if fresh.PublicPort.State != menuDataKnown {
		return menuDailyData{}, false
	}
	return fresh, true
}

// menuPublicPortAttempt runs one preview-then-apply attempt. It returns ok=false
// only when nothing should be shown: cancel, EOF, interrupt, or a snapshot that
// cannot support the task at all.
func menuPublicPortAttempt(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, data menuDailyData) (menuPortResult, bool) {
	if data.PublicPort.State != menuDataKnown {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
		return menuPortResult{}, false
	}
	portRaw, ok := menuRead(ctx, scanner, opts, cfg, "menu.publicPort.prompt")
	if !ok {
		return menuPortResult{}, false
	}
	port, err := strconv.Atoi(portRaw)
	if err != nil || port < 1 || port > 65535 {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		return menuPortResult{oldPort: data.PublicPort.Value, state: "NO_CHANGE", retryable: false}, true
	}
	if strconv.Itoa(port) == data.PublicPort.Value {
		return menuPortResult{oldPort: data.PublicPort.Value, newPort: data.PublicPort.Value, state: "NO_CHANGE"}, true
	}
	// A direct topology has no Nginx front: the client-facing port is the Xray
	// listener itself, so a public-port-only edit is a metadata no-op and would
	// leave clients pointing at a dead port. In that topology move the inbound
	// port together with the public port; keep them separate behind Nginx.
	direct := data.NginxService.State != menuDataKnown
	args := menuEditPortArgs(port, direct, "--dry-run", "--json")
	if cfg.root != "/" || host.InContainer() {
		args = append(args, "--container")
	}
	code, raw, errRaw := menuDispatchJSONErr(ctx, opts, cfg, "xray", args)
	if code != 0 {
		// A rejected preview is still a result: keep the old port, name the
		// failing validation point when the core reported one, and leave the
		// user on a result page instead of a bare exit-code line.
		return menuNewPortResult(cfg, data.PublicPort.Value, strconv.Itoa(port), menuFailureStateWithStderr(raw, errRaw), raw, errRaw), true
	}
	var preview menuConfigEditReport
	if json.Unmarshal(raw, &preview) != nil || !preview.DryRun || (!preview.NoChanges && len(preview.Changed) == 0) {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
		return menuPortResult{}, false
	}
	// config edit reports noChanges for public-port-only metadata commits even
	// when the public entry point changed. The changed fields are authoritative.
	if len(preview.Changed) == 0 {
		return menuPortResult{oldPort: data.PublicPort.Value, newPort: data.PublicPort.Value, state: "NO_CHANGE"}, true
	}
	transport := strings.TrimSpace(preview.Transport)
	if transport == "" {
		transport = i18n.T(cfg.lang, "menu.unknown")
	}
	previewKey := "menu.publicPort.preview"
	if direct {
		previewKey = "menu.publicPort.preview.direct"
	}
	previewText := i18n.T(cfg.lang, previewKey, data.PublicPort.Value, strconv.Itoa(port), transport)
	page := menuPublicPortConfirmPage(cfg.lang, previewText, direct)
	if !menuConfirmPage(ctx, scanner, opts, cfg, page) {
		menuRenderCancelled(opts, cfg)
		return menuPortResult{}, false
	}
	if ctx.Err() != nil {
		fmt.Fprintln(opts.Out)
		return menuPortResult{}, false
	}
	applyArgs := menuEditPortArgs(port, direct, "--yes", "--json")
	if cfg.root != "/" || host.InContainer() {
		applyArgs = append(applyArgs, "--container")
	}
	code, raw, errRaw = menuDispatchJSONErr(ctx, opts, cfg, "xray", applyArgs)
	if code != 0 {
		return menuNewPortResult(cfg, data.PublicPort.Value, strconv.Itoa(port), menuFailureStateWithStderr(raw, errRaw), raw, errRaw), true
	}
	return menuNewPortResult(cfg, data.PublicPort.Value, strconv.Itoa(port), menuPublicPortApplyState(raw), raw, nil), true
}

// menuNewPortResult assembles the state plus the bounded detail rows a result
// page can open on demand.
func menuNewPortResult(cfg config, oldPort, newPort, state string, raw, errRaw []byte) menuPortResult {
	result := menuPortResult{oldPort: oldPort, newPort: newPort, state: state}
	upper := strings.ToUpper(state)
	result.retryable = strings.Contains(upper, "FAILED") || strings.Contains(upper, "ROLLED_BACK") || strings.Contains(upper, "RECOVERY")
	var report menuConfigEditReport
	if json.Unmarshal(raw, &report) == nil {
		if len(report.Changed) > 0 {
			result.detail = append(result.detail, menuRow{Text: i18n.T(cfg.lang, "menu.edit.changed", strings.Join(menuSanitizeList(report.Changed), ", ")), Tone: menuToneMuted, Card: true, Wrap: true})
		}
		if report.NewSHA256 != "" {
			result.detail = append(result.detail, menuRow{Text: "sha256: " + report.NewSHA256, Tone: menuToneMuted, Card: true})
		}
		if report.BackupDir != "" {
			result.detail = append(result.detail, menuRow{Text: "backup: " + sanitizeMenuText(report.BackupDir), Tone: menuToneMuted, Card: true})
		}
		if report.FailurePoint != "" {
			result.detail = append(result.detail, menuRow{Text: "failurePoint: " + sanitizeMenuText(report.FailurePoint), Tone: menuToneMuted, Card: true, Wrap: true})
		}
		if len(report.Warnings) > 0 {
			result.detail = append(result.detail, menuRow{Text: "warning: " + menuSanitizeJoined(report.Warnings), Tone: menuToneWarning, Card: true, Wrap: true})
		}
	}
	if detail := menuFirstLine(string(errRaw)); detail != "" {
		result.detail = append(result.detail, menuRow{Text: "stderr: " + detail, Tone: menuToneMuted, Card: true, Wrap: true})
	}
	return result
}

// menuShowPublicPortResult renders the state family (committed, rolled back,
// failed, unverified, no change) with the next actions the state supports.
func menuShowPublicPortResult(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, result menuPortResult) string {
	upper := strings.ToUpper(result.state)
	rows := make([]menuRow, 0, 6)
	options := make([]menuResultOption, 0, 2)
	switch {
	case strings.Contains(upper, "COMMITTED"):
		if result.oldPort != "" && result.newPort != "" && result.oldPort != result.newPort {
			rows = append(rows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.port.result.change"), result.oldPort, result.newPort), Tone: menuToneMuted, Card: true})
		}
		rows = append(rows,
			menuRow{Text: i18n.T(cfg.lang, "menu.port.result.committed"), Tone: menuToneWarning, Card: true, Wrap: true},
			menuServiceReadinessRow(ctx, cfg),
			menuRow{Text: i18n.T(cfg.lang, "menu.port.result.next"), Tone: menuToneMuted, Card: true, Wrap: true},
		)
		options = append(options, menuResultOption{Key: "2", LabelKey: "menu.result.details"})
	case strings.Contains(upper, "ROLLED_BACK"):
		if result.oldPort != "" {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.summary.publicPort", result.oldPort), Tone: menuToneMuted, Card: true})
		}
		rows = append(rows,
			menuRow{Text: i18n.T(cfg.lang, "menu.result.state.rolledBack"), Tone: menuToneError, Card: true, Wrap: true},
			menuRow{Text: i18n.T(cfg.lang, "menu.port.result.uncommitted"), Tone: menuToneMuted, Card: true, Wrap: true},
			menuRow{Text: i18n.T(cfg.lang, "menu.port.result.failedNext"), Tone: menuToneMuted, Card: true, Wrap: true},
		)
		options = append(options, menuResultOption{Key: "1", LabelKey: "menu.port.result.retry"}, menuResultOption{Key: "2", LabelKey: "menu.result.details"})
	case strings.Contains(upper, "FAILED"):
		detail := strings.TrimSpace(strings.TrimPrefix(result.state, "FAILED · "))
		if result.oldPort != "" {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.summary.publicPort", result.oldPort), Tone: menuToneMuted, Card: true})
		}
		if detail != "" && detail != "FAILED" {
			rows = append(rows,
				menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.port.result.failed"), sanitizeMenuText(detail)), Tone: menuToneError, Card: true, Wrap: true},
				menuRow{Text: i18n.T(cfg.lang, "menu.port.result.uncommitted"), Tone: menuToneMuted, Card: true, Wrap: true},
				menuRow{Text: i18n.T(cfg.lang, "menu.port.result.failedNext"), Tone: menuToneMuted, Card: true, Wrap: true},
			)
		} else {
			rows = append(rows,
				menuRow{Text: i18n.T(cfg.lang, "menu.port.result.uncommitted"), Tone: menuToneError, Card: true, Wrap: true},
				menuRow{Text: i18n.T(cfg.lang, "menu.port.result.failedNext"), Tone: menuToneMuted, Card: true, Wrap: true},
			)
		}
		options = append(options, menuResultOption{Key: "1", LabelKey: "menu.port.result.retry"}, menuResultOption{Key: "2", LabelKey: "menu.result.details"})
	case strings.Contains(upper, "RECOVERY"), strings.Contains(upper, "PARTIAL"):
		if result.oldPort != "" {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.summary.publicPort", result.oldPort), Tone: menuToneMuted, Card: true})
		}
		rows = append(rows,
			menuRow{Text: i18n.T(cfg.lang, "menu.result.state.pending"), Tone: menuToneWarning, Card: true, Wrap: true},
			menuRow{Text: i18n.T(cfg.lang, "menu.port.result.uncommitted"), Tone: menuToneWarning, Card: true, Wrap: true},
		)
		options = append(options, menuResultOption{Key: "2", LabelKey: "menu.result.details"})
	case strings.Contains(upper, "NO_CHANGE"):
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.result.noChange"), Tone: menuToneMuted, Card: true, Wrap: true})
	default:
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.port.result.uncommitted"), Tone: menuToneWarning, Card: true, Wrap: true})
	}
	if len(result.detail) == 0 {
		options = nil
	}
	return menuShowResult(ctx, scanner, opts, cfg, menuPage{
		Title:   i18n.T(cfg.lang, "menu.action.publicPort"),
		Summary: rows,
	}, options, "menu.port.result.return")
}

// menuRenderPublicPortResult renders one port result page without a task loop.
// It is the page-level entry point the unit tests exercise; the interactive
// flow is menuShowPublicPortResult, which also owns the follow-up actions.
func menuRenderPublicPortResult(opts Options, cfg config, oldPort, newPort, state string) {
	menuShowPublicPortResult(context.Background(), bufio.NewScanner(opts.In), opts, cfg, menuPortResult{
		oldPort: oldPort, newPort: newPort, state: state,
	})
}
