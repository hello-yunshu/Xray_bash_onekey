package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/legacybridge"
)

// menuMigrationStep is one rung of the legacy migration ladder. The menu only
// offers the step the journal actually allows, so an operator cannot start an
// activation on an unvalidated plan or "roll back" a discarded one.
type menuMigrationStep struct {
	Key      string
	LabelKey string
	Mode     string
	Allowed  bool
}

// menuMigrationStatus reads the bounded bridge journal view. It never writes.
func menuMigrationStatus(ctx context.Context, opts Options, cfg config) (legacybridge.StatusReport, error) {
	code, raw, errRaw := menuDispatchJSONErr(ctx, opts, cfg, "bridge", []string{"status", "--json"})
	if code != 0 {
		return legacybridge.StatusReport{}, fmt.Errorf("%s", menuFailureDetail(raw, errRaw))
	}
	var report legacybridge.StatusReport
	if err := json.Unmarshal(raw, &report); err != nil {
		return legacybridge.StatusReport{}, err
	}
	return report, nil
}

// menuMigrationTask renders the migration ladder with the current journal state
// and runs one rung at a time: preflight/backup, candidate validation,
// activation, and the rollback that puts the legacy entry back.
func menuMigrationTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, data menuDailyData) {
	status, statusErr := menuMigrationStatus(ctx, opts, cfg)
	legacyDetected := data.Legacy.State == menuDataKnown
	state := strings.ToUpper(strings.TrimSpace(status.State))
	steps := []menuMigrationStep{
		{Key: "1", LabelKey: "menu.migrate.step.prepare", Mode: "prepare", Allowed: legacyDetected && (state == "" || state == legacybridge.StateRolledBack)},
		{Key: "2", LabelKey: "menu.migrate.step.validate", Mode: "validate", Allowed: state == legacybridge.StatePrepared || state == legacybridge.StateValidated},
		{Key: "3", LabelKey: "menu.migrate.step.activate", Mode: "activate", Allowed: state == legacybridge.StateValidated},
		{Key: "4", LabelKey: "menu.migrate.step.rollback", Mode: "rollback", Allowed: state == legacybridge.StateCommitted || state == legacybridge.StateValidated || state == legacybridge.StatePrepared},
		{Key: "5", LabelKey: "menu.migrate.step.status", Mode: "status", Allowed: true},
	}
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	// The footer advertises "? Help" and "L Language", so the page loops instead
	// of reading one key: both must return to this same ladder, not drop the
	// operator out of the migration task.
	for {
		cfg = menuSessionConfig(cfg)
		rows := make([]menuRow, 0, len(steps)+2)
		if statusErr != nil {
			rows = append(rows, menuRow{Text: "! " + i18n.T(cfg.lang, "menu.migrate.statusUnavailable"), Tone: menuToneWarning, Card: true, Wrap: true})
		} else {
			stateLabel := state
			if stateLabel == "" {
				stateLabel = i18n.T(cfg.lang, "menu.migrate.state.none")
			}
			rows = append(rows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.migrate.stateLine"), sanitizeMenuText(stateLabel)), Tone: menuToneMuted, Card: true, Wrap: true})
		}
		for _, step := range steps {
			label := step.Key + "  " + i18n.T(cfg.lang, step.LabelKey)
			tone := menuToneAction
			if !step.Allowed {
				label += "  [" + i18n.T(cfg.lang, "menu.notApplicable") + "]"
				tone = menuToneMuted
			}
			rows = append(rows, menuRow{Text: label, Tone: tone})
		}
		renderTerminalMenuPage(opts.Out, caps, menuPage{
			Title:          i18n.T(cfg.lang, "menu.group.migrationRepair"),
			Breadcrumb:     i18n.T(cfg.lang, "menu.migrate.title"),
			Summary:        rows,
			Footer:         menuShortcutRows(cfg.lang, caps, "0", "menu.back"),
			Prompt:         i18n.T(cfg.lang, "menu.prompt"),
			OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
		})
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return
		}
		choice := strings.TrimSpace(line)
		if next, handled := menuTaskNavKeys(ctx, scanner, opts, cfg, choice, func() menuPage {
			help := menuPage{Breadcrumb: i18n.T(cfg.lang, "menu.migrate.title")}
			for _, step := range steps {
				if !step.Allowed {
					continue
				}
				help.Summary = append(help.Summary, menuHelpNote(cfg.lang, step.LabelKey))
				switch step.Mode {
				case "prepare":
					help.Summary = append(help.Summary, menuHelpNote(cfg.lang, "menu.migrate.prepare.impact"))
				case "validate":
					help.Summary = append(help.Summary, menuHelpNote(cfg.lang, "menu.migrate.validate.confirm"))
				case "activate":
					help.Summary = append(help.Summary, menuHelpNote(cfg.lang, "menu.migrate.activate.impact"))
				case "rollback":
					help.Summary = append(help.Summary, menuHelpNote(cfg.lang, "menu.migrate.rollback.impact"))
				}
			}
			return help
		}); handled {
			cfg = next
			continue
		}
		if choice == "" || choice == "0" || choice == "b" || choice == "back" {
			return
		}
		var selected *menuMigrationStep
		for i := range steps {
			if steps[i].Key == choice {
				selected = &steps[i]
				break
			}
		}
		if selected == nil {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
			return
		}
		if !selected.Allowed {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.notApplicable"))
			return
		}
		switch selected.Mode {
		case "prepare":
			menuMigrationPrepare(ctx, scanner, opts, cfg)
		case "validate":
			menuMigrationValidate(ctx, scanner, opts, cfg)
		case "activate":
			menuMigrationActivate(ctx, scanner, opts, cfg)
		case "rollback":
			menuMigrationRollback(ctx, scanner, opts, cfg)
		case "status":
			menuMigrationShowStatus(ctx, scanner, opts, cfg, status, statusErr)
		}
		return
	}
}

// menuMigrationCandidate is the manager binary that will replace the legacy
// entry. It is the running Go binary, never an operator-supplied path and never
// a downloaded script, so the trusted-install path stays the only source.
func menuMigrationCandidate() string {
	if exe, err := os.Executable(); err == nil && exe != "" {
		return exe
	}
	return "/usr/local/bin/idleleo"
}

// menuMigrationRecovery locates the independent recovery entry that activation
// falls back to. It prefers a sibling idleleo-recover next to the running
// manager (the way a build or release bundles both binaries), then the
// already-installed copy. An empty result means the migration cannot be
// prepared and the menu says so before dispatching.
func menuMigrationRecovery(cfg config) string {
	if exe, err := os.Executable(); err == nil && exe != "" {
		sibling := filepath.Join(filepath.Dir(exe), "idleleo-recover")
		if menuRunnableFile(sibling) {
			return sibling
		}
	}
	installed := "/opt/idleleo/recovery/idleleo-recover"
	if cfg.root != "/" && cfg.root != "" {
		installed = filepath.Join(cfg.root, "opt/idleleo/recovery/idleleo-recover")
	}
	if menuRunnableFile(installed) {
		return installed
	}
	return ""
}

// menuMigrationValidator locates the real Xray binary used by `bridge validate`.
// A node cannot be validated against its own runtime config without it, so the
// menu resolves the installed path instead of asking the operator to type it.
func menuMigrationValidator(cfg config) string {
	candidates := []string{"/usr/local/bin/xray"}
	if cfg.root != "/" && cfg.root != "" {
		candidates = []string{filepath.Join(cfg.root, "usr/local/bin/xray")}
	}
	for _, p := range candidates {
		if menuRunnableFile(p) {
			return p
		}
	}
	return ""
}

// menuMigrationNginx locates the installed Nginx only when a config exists; a
// pure Xray host has no main config and validate correctly reports not
// applicable, so guessing a path would turn a healthy host into a failure.
func menuMigrationNginx(cfg config) string {
	candidates := []string{"/usr/sbin/nginx", "/usr/local/nginx/sbin/nginx"}
	if cfg.root != "/" && cfg.root != "" {
		candidates = []string{
			filepath.Join(cfg.root, "usr/sbin/nginx"),
			filepath.Join(cfg.root, "usr/local/nginx/sbin/nginx"),
		}
	}
	for _, p := range candidates {
		if menuRunnableFile(p) {
			return p
		}
	}
	return ""
}

func menuRunnableFile(path string) bool {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	return fi.Mode().Perm()&0o111 != 0
}

// menuInstalledRecoveryPath is the path activation reads when nothing was
// copied, so a failure message names where the operator has to put the binary.
func menuInstalledRecoveryPath(cfg config) string {
	if cfg.root != "/" && cfg.root != "" {
		return filepath.Join(cfg.root, "opt/idleleo/recovery/idleleo-recover")
	}
	return "/opt/idleleo/recovery/idleleo-recover"
}

// menuInstalledValidatorPath is where the manager expects the Xray binary.
func menuInstalledValidatorPath(cfg config) string {
	if cfg.root != "/" && cfg.root != "" {
		return filepath.Join(cfg.root, "usr/local/bin/xray")
	}
	return "/usr/local/bin/xray"
}

// menuMigrationExportPath is the metadata snapshot the hand-back compares
// against. It lives next to the bridge journal so an operator can find it after
// the rollback, and it is rewritten on every attempt.
func menuMigrationExportPath(cfg config) string {
	if cfg.root != "/" && cfg.root != "" {
		return filepath.Join(cfg.root, "var/lib/idleleo/bridge/rollback-export.json")
	}
	return "/var/lib/idleleo/bridge/rollback-export.json"
}

func menuMigrationPrepare(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	recovery := menuMigrationRecovery(cfg)
	page := menuPage{
		Title: i18n.T(cfg.lang, "menu.migrate.step.prepare"),
		Summary: []menuRow{
			{Text: i18n.T(cfg.lang, "menu.migrate.prepare.impact"), Tone: menuToneNormal, Card: true, Wrap: true},
			{Text: i18n.T(cfg.lang, "menu.migrate.prepare.candidate", sanitizeMenuText(menuMigrationCandidate())), Tone: menuToneMuted, Card: true, Wrap: true},
			{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Card: true, Wrap: true},
		},
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
			{Text: "1  " + i18n.T(cfg.lang, "menu.confirm.yes"), Tone: menuToneAction},
			{Text: "0  " + i18n.T(cfg.lang, "menu.cancel"), Tone: menuToneShortcut},
		}}},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	if recovery != "" {
		page.Summary = append(page.Summary, menuRow{
			Text: i18n.T(cfg.lang, "menu.migrate.prepare.recovery", sanitizeMenuText(recovery)),
			Tone: menuToneMuted, Card: true, Wrap: true,
		})
	}
	if recovery == "" {
		// Without the independent recovery entry activation is guaranteed to
		// fail, so refuse here with the exact path instead of staging metadata
		// and a snapshot that can never be committed.
		menuShowResult(ctx, scanner, opts, cfg, menuPage{
			Title: i18n.T(cfg.lang, "menu.migrate.step.prepare"),
			Summary: []menuRow{
				{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.migrate.prepare.noRecovery"), sanitizeMenuText(menuInstalledRecoveryPath(cfg))), Tone: menuToneError, Card: true, Wrap: true},
				{Text: i18n.T(cfg.lang, "menu.migrate.nothingSwitched"), Tone: menuToneMuted, Card: true, Wrap: true},
			},
		}, nil, "menu.migrate.return")
		return
	}
	if !menuConfirmPage(ctx, scanner, opts, cfg, page) {
		menuRenderCancelled(opts, cfg)
		return
	}
	args := []string{"prepare", "--json", "--candidate", menuMigrationCandidate(), "--recovery", recovery}
	args = append(args, menuBridgeContainerArgs(cfg)...)
	code, raw, errRaw := menuDispatchJSONErr(ctx, opts, cfg, "bridge", args)
	var report legacybridge.PrepareReport
	parseErr := json.Unmarshal(raw, &report)
	rows := []menuRow{}
	if code != 0 || parseErr != nil {
		detail := menuFailureDetail(raw, errRaw)
		if detail == "" {
			detail = i18n.T(cfg.lang, "menu.unknown")
		}
		rows = append(rows,
			menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.migrate.prepare.failed"), detail), Tone: menuToneError, Card: true, Wrap: true},
			menuRow{Text: i18n.T(cfg.lang, "menu.migrate.nothingSwitched"), Tone: menuToneMuted, Card: true, Wrap: true},
		)
		menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.migrate.step.prepare"), Summary: rows}, nil, "menu.migrate.return")
		return
	}
	rows = append(rows,
		menuRow{Text: i18n.T(cfg.lang, "menu.migrate.prepare.ok"), Tone: menuToneSuccess, Card: true, Wrap: true},
		menuLocalizedCountRow(cfg.lang, "menu.migrate.stateLine", sanitizeMenuText(report.State)+" · "+sanitizeMenuText(report.Verdict)),
		menuLocalizedCountRow(cfg.lang, "menu.migrate.candidateLine", sanitizeMenuText(report.CandidateVersion), sanitizeMenuText(report.CandidateSHA256)),
	)
	if report.PlanPath != "" {
		rows = append(rows, menuLocalizedCountRow(cfg.lang, "menu.migrate.planLine", sanitizeMenuText(report.PlanPath)))
	}
	if report.SnapshotPath != "" {
		rows = append(rows, menuLocalizedCountRow(cfg.lang, "menu.migrate.snapshotLine", sanitizeMenuText(report.SnapshotPath)))
	}
	rows = append(rows, menuLocalizedCountRow(cfg.lang, "menu.migrate.customLine", report.CustomItems, menuYesNo(cfg.lang, report.CustomAcked)))
	if len(report.Warnings) > 0 {
		rows = append(rows, menuRow{Text: "! " + menuSanitizeJoined(report.Warnings), Tone: menuToneWarning, Card: true, Wrap: true})
	}
	rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.migrate.nothingSwitched"), Tone: menuToneMuted, Card: true, Wrap: true})
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.migrate.step.prepare"), Summary: rows}, nil, "menu.migrate.return")
}

func menuMigrationValidate(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	validator := menuMigrationValidator(cfg)
	if validator == "" {
		menuShowResult(ctx, scanner, opts, cfg, menuPage{
			Title: i18n.T(cfg.lang, "menu.migrate.step.validate"),
			Summary: []menuRow{
				{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.migrate.validate.noValidator"), sanitizeMenuText(menuInstalledValidatorPath(cfg))), Tone: menuToneError, Card: true, Wrap: true},
				{Text: i18n.T(cfg.lang, "menu.migrate.nothingSwitched"), Tone: menuToneMuted, Card: true, Wrap: true},
			},
		}, nil, "menu.migrate.return")
		return
	}
	if !menuConfirm(ctx, scanner, opts, cfg, "menu.migrate.validate.confirm") {
		menuRenderCancelled(opts, cfg)
		return
	}
	args := []string{"validate", "--json", "--xray", validator}
	if nginx := menuMigrationNginx(cfg); nginx != "" {
		args = append(args, "--nginx", nginx)
	}
	args = append(args, menuBridgeContainerArgs(cfg)...)
	code, raw, errRaw := menuDispatchJSONErr(ctx, opts, cfg, "bridge", args)
	var report legacybridge.ValidateReport
	parseErr := json.Unmarshal(raw, &report)
	rows := []menuRow{}
	if code != 0 || parseErr != nil {
		detail := menuFailureDetail(raw, errRaw)
		if detail == "" {
			detail = i18n.T(cfg.lang, "menu.unknown")
		}
		rows = append(rows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.migrate.validate.failed"), detail), Tone: menuToneError, Card: true, Wrap: true})
		menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.migrate.step.validate"), Summary: rows}, nil, "menu.migrate.return")
		return
	}
	rows = append(rows,
		menuRow{Text: i18n.T(cfg.lang, "menu.migrate.validate.ok"), Tone: menuToneSuccess, Card: true, Wrap: true},
		menuLocalizedCountRow(cfg.lang, "menu.migrate.validate.exits", report.XrayExit, report.NginxExit, report.CandidateExit),
		menuLocalizedCountRow(cfg.lang, "menu.migrate.validate.state", sanitizeMenuText(report.State)),
	)
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.migrate.step.validate"), Summary: rows}, nil, "menu.migrate.return")
}

func menuMigrationActivate(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	page := menuPage{
		Title: i18n.T(cfg.lang, "menu.migrate.step.activate"),
		Summary: []menuRow{
			{Text: i18n.T(cfg.lang, "menu.migrate.activate.impact"), Tone: menuToneNormal, Card: true, Wrap: true},
			{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Card: true, Wrap: true},
		},
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
			{Text: "1  " + i18n.T(cfg.lang, "menu.confirm.yes"), Tone: menuToneAction},
			{Text: "0  " + i18n.T(cfg.lang, "menu.cancel"), Tone: menuToneShortcut},
		}}},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	if !menuConfirmPage(ctx, scanner, opts, cfg, page) {
		menuRenderCancelled(opts, cfg)
		return
	}
	args := []string{"activate", "--json"}
	args = append(args, menuBridgeContainerArgs(cfg)...)
	code, raw, errRaw := menuDispatchJSONErr(ctx, opts, cfg, "bridge", args)
	var report legacybridge.ActivateReport
	parseErr := json.Unmarshal(raw, &report)
	rows := []menuRow{}
	if code != 0 || parseErr != nil {
		detail := menuFailureDetail(raw, errRaw)
		if detail == "" {
			detail = i18n.T(cfg.lang, "menu.unknown")
		}
		rows = append(rows,
			menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.migrate.activate.failed"), detail), Tone: menuToneError, Card: true, Wrap: true},
			menuRow{Text: i18n.T(cfg.lang, "menu.migrate.activate.recoverHint"), Tone: menuToneMuted, Card: true, Wrap: true},
		)
		menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.migrate.step.activate"), Summary: rows}, nil, "menu.migrate.return")
		return
	}
	rows = append(rows,
		menuRow{Text: i18n.T(cfg.lang, "menu.migrate.activate.ok"), Tone: menuToneSuccess, Card: true, Wrap: true},
		menuLocalizedCountRow(cfg.lang, "menu.migrate.activate.entry", sanitizeMenuText(report.Entry)),
		menuLocalizedCountRow(cfg.lang, "menu.migrate.activate.cron", report.RemovedCron, len(report.DeferredTasks)),
		menuLocalizedCountRow(cfg.lang, "menu.migrate.activate.services", sanitizeMenuText(report.ServiceXray), sanitizeMenuText(report.ServiceNginx)),
		menuRow{Text: "! " + i18n.T(cfg.lang, "menu.result.verify.client"), Tone: menuToneWarning, Card: true, Wrap: true},
	)
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.migrate.step.activate"), Summary: rows}, nil, "menu.migrate.return")
}

func menuMigrationRollback(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	page := menuPage{
		Title: i18n.T(cfg.lang, "menu.migrate.step.rollback"),
		Summary: []menuRow{
			{Text: i18n.T(cfg.lang, "menu.migrate.rollback.impact"), Tone: menuToneNormal, Card: true, Wrap: true},
			{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Card: true, Wrap: true},
		},
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
			{Text: "1  " + i18n.T(cfg.lang, "menu.confirm.yes"), Tone: menuToneAction},
			{Text: "0  " + i18n.T(cfg.lang, "menu.cancel"), Tone: menuToneShortcut},
		}}},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	if !menuConfirmPage(ctx, scanner, opts, cfg, page) {
		menuRenderCancelled(opts, cfg)
		return
	}
	// Deactivation refuses to run without the export document that pins the
	// metadata it is about to remove, so the menu writes that snapshot itself
	// instead of asking an operator to type a path. If the export fails nothing
	// has been switched yet.
	exportPath := menuMigrationExportPath(cfg)
	if code, raw, errRaw := menuDispatchJSONErr(ctx, opts, cfg, "metadata", []string{"export", "--out", exportPath}); code != 0 {
		detail := menuFailureDetail(raw, errRaw)
		if detail == "" {
			detail = sanitizeMenuText(exportPath)
		}
		rows := []menuRow{
			{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.migrate.rollback.exportFailed"), sanitizeMenuText(detail)), Tone: menuToneError, Card: true, Wrap: true},
			{Text: i18n.T(cfg.lang, "menu.migrate.nothingSwitched"), Tone: menuToneMuted, Card: true, Wrap: true},
		}
		menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.migrate.step.rollback"), Summary: rows}, nil, "menu.migrate.return")
		return
	}
	args := []string{"deactivate", "--json", "--export", exportPath}
	args = append(args, menuBridgeContainerArgs(cfg)...)
	code, raw, errRaw := menuDispatchJSONErr(ctx, opts, cfg, "bridge", args)
	var report legacybridge.DeactivateReport
	parseErr := json.Unmarshal(raw, &report)
	rows := []menuRow{}
	if code != 0 || parseErr != nil {
		detail := menuFailureDetail(raw, errRaw)
		if detail == "" {
			detail = i18n.T(cfg.lang, "menu.unknown")
		}
		rows = append(rows,
			menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.migrate.rollback.failed"), detail), Tone: menuToneError, Card: true, Wrap: true},
			menuRow{Text: i18n.T(cfg.lang, "menu.migrate.activate.recoverHint"), Tone: menuToneMuted, Card: true, Wrap: true},
		)
		menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.migrate.step.rollback"), Summary: rows}, nil, "menu.migrate.return")
		return
	}
	rows = append(rows,
		menuRow{Text: i18n.T(cfg.lang, "menu.migrate.rollback.ok"), Tone: menuToneSuccess, Card: true, Wrap: true},
		menuLocalizedCountRow(cfg.lang, "menu.migrate.rollback.state", sanitizeMenuText(report.State)),
		menuLocalizedCountRow(cfg.lang, "menu.migrate.activate.entry", sanitizeMenuText(report.Entry)),
	)
	if report.ExportPath != "" {
		rows = append(rows, menuLocalizedCountRow(cfg.lang, "menu.migrate.rollback.export", sanitizeMenuText(report.ExportPath)))
	}
	if report.MetadataArchive != "" {
		rows = append(rows, menuLocalizedCountRow(cfg.lang, "menu.migrate.rollback.archive", sanitizeMenuText(report.MetadataArchive)))
	}
	rows = append(rows, menuRow{Text: "! " + i18n.T(cfg.lang, "menu.result.verify.client"), Tone: menuToneWarning, Card: true, Wrap: true})
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.migrate.step.rollback"), Summary: rows}, nil, "menu.migrate.return")
}

func menuMigrationShowStatus(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, status legacybridge.StatusReport, statusErr error) {
	rows := []menuRow{}
	if statusErr != nil {
		detail := statusErr.Error()
		if detail == "" {
			detail = i18n.T(cfg.lang, "menu.unknown")
		}
		rows = append(rows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.migrate.statusUnavailableDetail"), sanitizeMenuText(detail)), Tone: menuToneWarning, Card: true, Wrap: true})
	} else {
		state := strings.ToUpper(strings.TrimSpace(status.State))
		if state == "" {
			state = i18n.T(cfg.lang, "menu.migrate.state.none")
		}
		rows = append(rows,
			menuLocalizedCountRow(cfg.lang, "menu.migrate.stateLine", sanitizeMenuText(state)),
			menuLocalizedCountRow(cfg.lang, "menu.migrate.statusVerdict", sanitizeMenuText(status.Verdict)),
			menuLocalizedCountRow(cfg.lang, "menu.migrate.activate.entry", sanitizeMenuText(status.Entry)),
		)
		if len(status.ScheduledJobs) > 0 {
			rows = append(rows, menuLocalizedCountRow(cfg.lang, "menu.migrate.statusJobs", strings.Join(menuSanitizeList(status.ScheduledJobs), ", ")))
		}
		if len(status.DegradedJobs) > 0 {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.migrate.statusDegraded", strings.Join(menuSanitizeList(status.DegradedJobs), ", ")), Tone: menuToneWarning, Card: true, Wrap: true})
		}
		if len(status.DeferredTasks) > 0 {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.migrate.statusDeferred", strings.Join(menuSanitizeList(status.DeferredTasks), ", ")), Tone: menuToneMuted, Card: true, Wrap: true})
		}
	}
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.migrate.step.status"), Summary: rows}, nil, "menu.migrate.return")
}

// menuBridgeContainerArgs mirrors every other menu task: a sandbox root or a
// container needs the explicit container acknowledgement, a real root does not.
func menuBridgeContainerArgs(cfg config) []string {
	if cfg.root != "/" || host.InContainer() {
		return []string{"--container"}
	}
	return nil
}

func menuYesNo(lang string, value bool) string {
	if value {
		return i18n.T(lang, "menu.yes")
	}
	return i18n.T(lang, "menu.no")
}
