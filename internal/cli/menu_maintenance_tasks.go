package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/backup"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/schedule"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
)

const (
	menuMaintenanceDefaultWebrootRel = "etc/idleleo/conf"
	menuMaintenanceCertRel           = "etc/idleleo/cert/xray.crt"
	menuMaintenanceKeyRel            = "etc/idleleo/cert/xray.key"
	menuMaintenanceArchivePageSize   = 9
)

// menuMaintenanceArchive is a regular archive in the manager-owned backup
// directory. Paths are never accepted from directory enumeration as executable
// arguments: the selected index is re-resolved against this snapshot.
type menuMaintenanceArchive struct {
	Name    string
	Path    string
	Size    int64
	ModTime time.Time
}

type menuMaintenanceArchiveListing struct {
	Archives []menuMaintenanceArchive
	Err      error
}

type menuMaintenanceCertDefaults struct {
	Domain        string
	Webroot       string
	CertRel       string
	KeyRel        string
	ACMEDirectory string
	Err           error
}

// runMenuMaintenanceTask is the isolated adapter entry point for the
// maintenance routes owned by this file. It returns false for modes it does not
// own, leaving the existing menu dispatcher in control. A true return means the
// task reached a terminal page (or was cancelled), not that its write succeeded.
func runMenuMaintenanceTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice, data menuDailyData) bool {
	cfg = menuSessionConfig(cfg)
	switch selected.mode {
	case "backup-restore":
		return menuBackupRestoreTask(ctx, scanner, opts, cfg)
	case "backup-verify":
		menuMaintenanceBackupVerify(ctx, scanner, opts, cfg)
	case "backup-recover":
		menuMaintenanceBackupRecover(ctx, scanner, opts, cfg)
	case "repair-preview":
		menuMaintenanceRepairPreview(ctx, scanner, opts, cfg)
	case "cert-renew-check":
		menuMaintenanceCertRenewCheck(ctx, scanner, opts, cfg, data)
	case "cert-issue":
		menuMaintenanceCertIssue(ctx, scanner, opts, cfg, data)
	case "schedule-install":
		menuMaintenanceScheduleInstall(ctx, scanner, opts, cfg, "")
	case "schedule-remove":
		menuMaintenanceScheduleRemove(ctx, scanner, opts, cfg, "")
	case "geodata-schedule-install":
		menuMaintenanceScheduleInstall(ctx, scanner, opts, cfg, "geodata-refresh")
	case "geodata-schedule-remove":
		menuMaintenanceScheduleRemove(ctx, scanner, opts, cfg, "geodata-refresh")
	case "cert-schedule-install":
		menuMaintenanceScheduleInstall(ctx, scanner, opts, cfg, "cert-renew")
	case "cert-schedule-remove":
		menuMaintenanceScheduleRemove(ctx, scanner, opts, cfg, "cert-renew")
	default:
		return false
	}
	return true
}

// menuBackupRestoreTask owns the complete restore interaction, including its
// result page. It never asks for an absolute path unless the operator explicitly
// chooses the advanced option. Cancellation and EOF happen before dispatch.
func menuBackupRestoreTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) bool {
	archive, ok := menuMaintenanceChooseArchive(ctx, scanner, opts, cfg, "menu.action.backupRestore")
	if !ok || ctx.Err() != nil {
		return true
	}
	previewArgs := []string{"restore", "--archive", archive, "--dry-run", "--json"}
	if cfg.root != "/" || host.InContainer() {
		previewArgs = append(previewArgs, "--container")
	}
	code, raw, errRaw := menuDispatchJSONErr(ctx, opts, cfg, "backup", previewArgs)
	if code != 0 {
		menuMaintenanceCommandFailure(ctx, scanner, opts, cfg, "menu.action.backupRestore", raw, errRaw)
		return true
	}
	var preview backup.Report
	if err := json.Unmarshal(raw, &preview); err != nil {
		menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.action.backupRestore", "menu.backup.result.invalidReport")
		return true
	}

	rows := []menuRow{
		{Text: i18n.T(cfg.lang, "menu.restore.preview"), Tone: menuToneNormal, Wrap: true, Card: true},
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.archive.selected"), sanitizeMenuText(archive)), Tone: menuToneMuted, Wrap: true, Card: true},
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.restore.dryRunSummary"), preview.Files, sanitizeMenuText(preview.Archive)), Tone: menuToneMuted, Wrap: true, Card: true},
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.restore.previewCounts"), len(preview.Changes), menuMaintenanceChangedCount(preview.Changes)), Tone: menuToneNormal, Wrap: true, Card: true},
	}
	if len(preview.Changes) > 0 {
		shown := preview.Changes
		if len(shown) > 12 {
			shown = shown[:12]
		}
		for _, change := range shown {
			rows = append(rows, menuRow{Text: menuMaintenanceChangeText(cfg.lang, change), Tone: menuToneMuted, Wrap: true, Card: true})
		}
		if len(preview.Changes) > len(shown) {
			rows = append(rows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.restore.moreFiles"), len(preview.Changes)-len(shown)), Tone: menuToneMuted, Wrap: true, Card: true})
		}
	}
	impactKey := "menu.restore.impactSystem"
	if cfg.root != "/" {
		impactKey = "menu.restore.impactSandbox"
	}
	rows = append(rows,
		menuRow{Text: i18n.T(cfg.lang, impactKey), Tone: menuToneWarning, Wrap: true, Card: true},
		menuRow{Text: i18n.T(cfg.lang, "menu.confirm.restore"), Tone: menuToneNormal, Wrap: true, Card: true},
		menuRow{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Wrap: true, Card: true},
	)
	page := menuMaintenanceConfirmPage(cfg, "menu.action.backupRestore", rows)
	if !menuConfirmPage(ctx, scanner, opts, cfg, page) || ctx.Err() != nil {
		menuMaintenanceCancelled(ctx, scanner, opts, cfg, "menu.action.backupRestore")
		return true
	}

	restoreArgs := []string{"restore", "--archive", archive, "--json", "--yes"}
	if cfg.root != "/" || host.InContainer() {
		restoreArgs = append(restoreArgs, "--container")
	}
	code, raw, errRaw = menuDispatchJSONErr(ctx, opts, cfg, "backup", restoreArgs)
	if code != 0 {
		menuMaintenanceCommandFailure(ctx, scanner, opts, cfg, "menu.action.backupRestore", raw, errRaw)
		return true
	}
	var result backup.Report
	if err := json.Unmarshal(raw, &result); err != nil {
		menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.action.backupRestore", "menu.backup.result.invalidReport")
		return true
	}
	resultRows := []menuRow{
		{Text: i18n.T(cfg.lang, "menu.maintenance.restore.done"), Tone: menuToneSuccess, Wrap: true, Card: true},
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.restore.restoredCount"), len(result.Restored)), Tone: menuToneNormal, Wrap: true, Card: true},
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.restore.preBackup"), sanitizeMenuText(result.PreBackup)), Tone: menuToneMuted, Wrap: true, Card: true},
		// Machine-stable field names are retained for existing terminal transcripts
		// and operator scripts; all surrounding result text is localized.
		{Text: fmt.Sprintf("restored=%d preBackup=%s", len(result.Restored), sanitizeMenuText(result.PreBackup)), Tone: menuToneMuted, Wrap: true, Card: true},
	}
	resultRows = append(resultRows, menuMaintenanceWarningRows(cfg.lang, result.Warnings)...)
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.action.backupRestore"), Summary: resultRows}, nil, "menu.back")
	return true
}

func menuMaintenanceBackupVerify(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	archive, ok := menuMaintenanceChooseArchive(ctx, scanner, opts, cfg, "menu.action.backupVerify")
	if !ok || ctx.Err() != nil {
		return
	}
	menuMaintenanceVerifyArchive(ctx, scanner, opts, cfg, archive)
}

var menuBackupVerifyDispatch = menuDispatchJSONErr

// menuMaintenanceVerifyArchive verifies a known archive without asking the
// operator to select it again. The create-result action passes the exact path
// from its typed report; ordinary verification still uses the archive chooser.
func menuMaintenanceVerifyArchive(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, archive string) {
	archive = strings.TrimSpace(archive)
	if archive == "" || ctx.Err() != nil {
		return
	}
	code, raw, errRaw := menuBackupVerifyDispatch(ctx, opts, cfg, "backup", []string{"verify", "--archive", archive, "--json"})
	if code != 0 {
		menuMaintenanceCommandFailure(ctx, scanner, opts, cfg, "menu.action.backupVerify", raw, errRaw)
		return
	}
	var manifest backup.Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.action.backupVerify", "menu.backup.result.invalidReport")
		return
	}
	rows := []menuRow{
		{Text: i18n.T(cfg.lang, "menu.maintenance.verify.ok"), Tone: menuToneSuccess, Wrap: true, Card: true},
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.verify.summary"), len(manifest.Entries), sanitizeMenuText(manifest.CreatedAt), menuMaintenanceYesNo(cfg.lang, manifest.IncludeGeo))},
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.archive.selected"), sanitizeMenuText(archive)), Tone: menuToneMuted, Wrap: true, Card: true},
	}
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.action.backupVerify"), Summary: rows}, nil, "menu.back")
}

func menuMaintenanceBackupRecover(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	dryCode, dryRaw, dryErr := menuDispatchJSONErr(ctx, opts, cfg, "backup", []string{"recover", "--dry-run", "--json"})
	var preview backup.RecoverReport
	previewValid := json.Unmarshal(dryRaw, &preview) == nil
	if dryCode != 0 || !previewValid {
		menuMaintenanceCommandFailure(ctx, scanner, opts, cfg, "menu.maintenance.recover.title", dryRaw, dryErr)
		return
	}
	pending := preview.State == backup.RestoreStatePrepared || preview.State == backup.RestoreStateApplying || preview.State == backup.RestoreStateRecoveryNeeded
	rows := []menuRow{
		{Text: i18n.T(cfg.lang, "menu.maintenance.recover.impact"), Tone: menuToneWarning, Wrap: true, Card: true},
	}
	if preview.State == "" {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.maintenance.recover.none"), Tone: menuToneNormal, Wrap: true, Card: true})
	} else {
		rows = append(rows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.recover.state"), sanitizeMenuText(preview.State)), Tone: menuToneNormal, Wrap: true, Card: true})
	}
	if !pending {
		statusKey := "menu.maintenance.recover.converged"
		tone := menuToneSuccess
		switch preview.State {
		case "":
			statusKey = "menu.maintenance.recover.none"
		case backup.RestoreStateCommitted, backup.RestoreStateRolledBack:
		default:
			statusKey = "menu.maintenance.recover.notConverged"
			tone = menuToneError
		}
		menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.maintenance.recover.title"), Summary: []menuRow{
			{Text: i18n.T(cfg.lang, statusKey), Tone: tone, Wrap: true, Card: true},
		}}, nil, "menu.back")
		return
	}
	rows = append(rows,
		menuRow{Text: i18n.T(cfg.lang, "menu.maintenance.recover.pending"), Tone: menuToneWarning, Wrap: true, Card: true},
		menuRow{Text: i18n.T(cfg.lang, "menu.maintenance.recover.confirm"), Tone: menuToneNormal, Wrap: true, Card: true},
		menuRow{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Wrap: true, Card: true},
	)
	if !menuConfirmPage(ctx, scanner, opts, cfg, menuMaintenanceConfirmPage(cfg, "menu.maintenance.recover.title", rows)) || ctx.Err() != nil {
		menuMaintenanceCancelled(ctx, scanner, opts, cfg, "menu.maintenance.recover.title")
		return
	}
	args := []string{"recover", "--json"}
	if cfg.root != "/" || host.InContainer() {
		args = append(args, "--container")
	}
	code, raw, errRaw := menuDispatchJSONErr(ctx, opts, cfg, "backup", args)
	if code != 0 {
		menuMaintenanceCommandFailure(ctx, scanner, opts, cfg, "menu.maintenance.recover.title", raw, errRaw)
		return
	}
	var result backup.RecoverReport
	if err := json.Unmarshal(raw, &result); err != nil {
		menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.maintenance.recover.title", "menu.backup.result.invalidReport")
		return
	}
	tone := menuToneSuccess
	statusKey := "menu.maintenance.recover.converged"
	if !result.Converged {
		tone = menuToneError
		statusKey = "menu.maintenance.recover.notConverged"
	}
	resultRows := []menuRow{
		{Text: i18n.T(cfg.lang, statusKey), Tone: tone, Wrap: true, Card: true},
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.recover.action"), sanitizeMenuText(result.Action), sanitizeMenuText(result.State)), Tone: menuToneMuted, Wrap: true, Card: true},
	}
	resultRows = append(resultRows, menuMaintenanceWarningRows(cfg.lang, result.Warnings)...)
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.maintenance.recover.title"), Summary: resultRows}, nil, "menu.back")
}

func menuMaintenanceCertRenewCheck(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, data menuDailyData) {
	if cfg.root != "/" {
		menuMaintenanceUnsupported(ctx, scanner, opts, cfg, "menu.action.certRenewCheck", "menu.maintenance.cert.realRootOnly")
		return
	}
	defaults := menuMaintenanceCertDefaultsFor(cfg, data)
	if defaults.Err != nil {
		menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.action.certRenewCheck", "menu.maintenance.schedule.configUnreadable")
		return
	}
	domain, ok := menuMaintenanceReadDomain(ctx, scanner, opts, cfg, defaults.Domain)
	if !ok || ctx.Err() != nil {
		return
	}
	args := menuMaintenanceCertArgs(domain, defaults.Webroot, defaults.CertRel, defaults.KeyRel)
	directory := defaults.ACMEDirectory
	if directory == "" {
		directory = schedule.ACMEStagingDirectory
	}
	args = append(args, "--directory", directory, "--dry-run", "--json")
	code, raw, errRaw := menuDispatchJSONErr(ctx, opts, cfg, "xray", append([]string{"cert", "renew"}, args...))
	if code != 0 {
		menuMaintenanceCommandFailure(ctx, scanner, opts, cfg, "menu.action.certRenewCheck", raw, errRaw)
		return
	}
	var inspection struct {
		Domain        string `json:"domain"`
		State         string `json:"state"`
		Missing       bool   `json:"missing"`
		UserManaged   bool   `json:"userManaged"`
		Due           bool   `json:"due"`
		RemainingDays int    `json:"remainingDays"`
		NotAfter      string `json:"notAfter"`
		RenewAt       string `json:"renewAt"`
		Reason        string `json:"reason"`
	}
	if err := json.Unmarshal(raw, &inspection); err != nil {
		menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.action.certRenewCheck", "menu.backup.result.invalidReport")
		return
	}
	state := inspection.State
	if state == "" {
		switch {
		case inspection.Missing:
			state = "missing"
		case inspection.UserManaged:
			state = "user-managed"
		case inspection.Due:
			state = "due"
		default:
			state = "not-due"
		}
	}
	switch state {
	case "missing", "user-managed", "due", "not-due":
	default:
		state = "unknown"
	}
	rows := []menuRow{
		{Text: i18n.T(cfg.lang, "menu.maintenance.cert.check.dryRun"), Tone: menuToneNormal, Wrap: true, Card: true},
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.cert.check.state"), i18n.T(cfg.lang, "menu.maintenance.cert.state."+state), inspection.RemainingDays), Tone: menuToneMuted, Wrap: true, Card: true},
	}
	if inspection.NotAfter != "" {
		rows = append(rows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.cert.check.notAfter"), sanitizeMenuText(inspection.NotAfter)), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	if inspection.RenewAt != "" {
		rows = append(rows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.cert.check.renewAt"), sanitizeMenuText(inspection.RenewAt)), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	if inspection.Reason != "" {
		rows = append(rows, menuRow{Text: sanitizeMenuText(inspection.Reason), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	if defaults.ACMEDirectory != "" {
		directoryKey := "menu.maintenance.cert.ca.stagingShort"
		if defaults.ACMEDirectory == schedule.ACMEProductionDirectory {
			directoryKey = "menu.maintenance.cert.ca.productionShort"
		}
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, directoryKey), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.action.certRenewCheck"), Summary: rows}, nil, "menu.back")
}

func menuMaintenanceCertIssue(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, data menuDailyData) {
	if cfg.root != "/" {
		// The existing xray cert command deliberately accepts only the real root.
		// Say so before asking for values instead of collecting a doomed request.
		menuMaintenanceUnsupported(ctx, scanner, opts, cfg, "menu.action.certIssue", "menu.maintenance.cert.realRootOnly")
		return
	}
	defaults := menuMaintenanceCertDefaultsFor(cfg, data)
	if defaults.Err != nil {
		menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.action.certIssue", "menu.maintenance.schedule.configUnreadable")
		return
	}
	domain, ok := menuMaintenanceReadDomain(ctx, scanner, opts, cfg, defaults.Domain)
	if !ok || ctx.Err() != nil {
		return
	}
	production, ok := menuMaintenanceChooseCA(ctx, scanner, opts, cfg)
	if !ok || ctx.Err() != nil {
		return
	}
	caKey := "menu.maintenance.cert.ca.staging"
	if production {
		caKey = "menu.maintenance.cert.ca.production"
	}
	certOut := menuMaintenanceAbsFromRoot("/", defaults.CertRel)
	keyOut := menuMaintenanceAbsFromRoot("/", defaults.KeyRel)
	rows := []menuRow{
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.cert.review"), sanitizeMenuText(domain), sanitizeMenuText(defaults.Webroot), sanitizeMenuText(certOut), sanitizeMenuText(keyOut)), Tone: menuToneNormal, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, caKey), Tone: menuToneWarning, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.confirm.certIssue"), Tone: menuToneNormal, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Wrap: true, Card: true},
	}
	if !menuConfirmPage(ctx, scanner, opts, cfg, menuMaintenanceConfirmPage(cfg, "menu.action.certIssue", rows)) || ctx.Err() != nil {
		menuMaintenanceCancelled(ctx, scanner, opts, cfg, "menu.action.certIssue")
		return
	}
	args := append([]string{"cert", "issue"}, menuMaintenanceCertArgs(domain, defaults.Webroot, defaults.CertRel, defaults.KeyRel)...)
	if production {
		args = append(args, "--production")
	} else {
		// Selecting the explicit staging choice must not inherit the process
		// environment's IDLELEO_ACME_DIRECTORY and silently use another CA.
		args = append(args, "--directory", schedule.ACMEStagingDirectory)
	}
	args = append(args, "--json")
	code, raw, errRaw := menuDispatchJSONErr(ctx, opts, cfg, "xray", args)
	if code != 0 {
		menuMaintenanceCommandFailure(ctx, scanner, opts, cfg, "menu.action.certIssue", raw, errRaw)
		return
	}
	var result struct {
		Domain      string `json:"domain"`
		Issued      bool   `json:"issued"`
		Skipped     bool   `json:"skipped"`
		NotAfter    string `json:"notAfter"`
		Reason      string `json:"reason"`
		Certificate string `json:"certificate"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.action.certIssue", "menu.backup.result.invalidReport")
		return
	}
	stateKey := "menu.maintenance.cert.issue.skipped"
	tone := menuToneWarning
	if result.Issued {
		stateKey = "menu.maintenance.cert.issue.issued"
		tone = menuToneSuccess
	}
	resultRows := []menuRow{{Text: i18n.T(cfg.lang, stateKey), Tone: tone, Wrap: true, Card: true}}
	if result.Domain != "" {
		resultRows = append(resultRows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.cert.result.domain"), sanitizeMenuText(result.Domain)), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	if result.NotAfter != "" {
		resultRows = append(resultRows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.cert.check.notAfter"), sanitizeMenuText(result.NotAfter)), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	if result.Reason != "" {
		resultRows = append(resultRows, menuRow{Text: sanitizeMenuText(result.Reason), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	resultRows = append(resultRows, menuRow{Text: i18n.T(cfg.lang, "menu.maintenance.cert.scheduleHint"), Tone: menuToneMuted, Wrap: true, Card: true})
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.action.certIssue"), Summary: resultRows}, nil, "menu.back")
}

func menuMaintenanceScheduleInstall(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, onlyJob string) {
	if onlyJob == "cert-renew" {
		// Read the domain before the impact page so Enter accepts the prefill and
		// cancellation never reaches the installer.
		preliminary, err := schedule.LoadConfig(cfg.root)
		if err != nil {
			menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.action.schedule", "menu.maintenance.schedule.configUnreadable")
			return
		}
		domain, ok := menuMaintenanceReadDomain(ctx, scanner, opts, cfg, preliminary.CertDomain)
		if !ok || ctx.Err() != nil {
			return
		}
		menuMaintenanceScheduleInstallWithDomain(ctx, scanner, opts, cfg, onlyJob, domain)
		return
	}
	menuMaintenanceScheduleInstallWithDomain(ctx, scanner, opts, cfg, onlyJob, "")
}

func menuMaintenanceScheduleInstallWithDomain(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, onlyJob, selectedDomain string) {
	// schedule install always writes the complete fixed job set. In particular,
	// selecting the certificate or GeoData entry must not silently enable
	// auto-update or stats collection under a single-job label.
	cfgSchedule, err := schedule.LoadConfig(cfg.root)
	if err != nil {
		menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.action.schedule", "menu.maintenance.schedule.configUnreadable")
		return
	}
	status, statusErr := schedule.Status(ctx, cfg.root)
	installed := statusErr == nil && status.Installed
	domain := cfgSchedule.CertDomain
	if selectedDomain != "" {
		domain = selectedDomain
	}
	if domain == "" && onlyJob != "cert-renew" {
		if metadata, ok := menuMaintenanceLoadMetadata(cfg.root); ok && metadata.TLS == "TLS" && metadata.Install != nil {
			for _, name := range metadata.Install.ServerNames {
				if menuMaintenanceLooksLikeDomain(name) {
					domain = name
					break
				}
			}
		}
	}
	webroot := cfgSchedule.CertWebroot
	if webroot == "" {
		webroot = menuMaintenanceDefaultWebrootRel
	}
	certRel := cfgSchedule.CertFile
	if certRel == "" {
		certRel = menuMaintenanceCertRel
	}
	keyRel := cfgSchedule.CertKeyFile
	if keyRel == "" {
		keyRel = menuMaintenanceKeyRel
	}
	jobs := append([]string(nil), schedule.Jobs...)
	rows := []menuRow{
		{Text: i18n.T(cfg.lang, "menu.maintenance.schedule.install.impact"), Tone: menuToneWarning, Wrap: true, Card: true},
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.schedule.jobs"), strings.Join(jobs, ", ")), Tone: menuToneNormal, Wrap: true, Card: true},
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.schedule.interval"), cfgSchedule.IntervalSeconds), Tone: menuToneMuted, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.maintenance.schedule.autoUpdate"), Tone: menuToneMuted, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.maintenance.schedule.noApply"), Tone: menuToneMuted, Wrap: true, Card: true},
	}
	if onlyJob != "" {
		rows = append(rows,
			menuRow{Text: i18n.T(cfg.lang, "menu.maintenance.schedule.fullInstallNote"), Tone: menuToneWarning, Wrap: true, Card: true},
			menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.schedule.selectedJob"), onlyJob), Tone: menuToneMuted, Wrap: true, Card: true},
		)
	}
	if onlyJob == "cert-renew" && domain == "" {
		// menuMaintenanceReadDomain rejects blank values, so this is defensive
		// only; never install a renewal job that cannot run.
		menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.action.schedule", "menu.maintenance.schedule.certDomainRequired")
		return
	}
	if installed {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.maintenance.schedule.alreadyInstalled"), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	rows = append(rows,
		menuRow{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Wrap: true, Card: true},
	)
	if !menuConfirmPage(ctx, scanner, opts, cfg, menuMaintenanceConfirmPage(cfg, "menu.action.schedule", rows)) || ctx.Err() != nil {
		menuMaintenanceCancelled(ctx, scanner, opts, cfg, "menu.action.schedule")
		return
	}
	args, argsErr := menuMaintenanceScheduleInstallArgs(cfg.root, cfgSchedule, domain, webroot, certRel, keyRel)
	if argsErr != nil {
		menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.action.schedule", "menu.maintenance.schedule.configUnreadable")
		return
	}
	if cfg.root != "/" || host.InContainer() {
		args = append(args, "--container")
	}
	code, raw, errRaw := menuDispatchJSONErr(ctx, opts, cfg, "schedule", args)
	if code != 0 {
		menuMaintenanceCommandFailure(ctx, scanner, opts, cfg, "menu.action.schedule", raw, errRaw)
		return
	}
	var report schedule.InstallReport
	if err := json.Unmarshal(raw, &report); err != nil {
		menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.action.schedule", "menu.backup.result.invalidReport")
		return
	}
	resultRows := []menuRow{
		{Text: i18n.T(cfg.lang, "menu.maintenance.schedule.installed"), Tone: menuToneSuccess, Wrap: true, Card: true},
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.schedule.jobs"), strings.Join(report.Jobs, ", ")), Tone: menuToneMuted, Wrap: true, Card: true},
	}
	for _, degraded := range report.DegradedJobs {
		resultRows = append(resultRows, menuRow{Text: sanitizeMenuText(degraded), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.action.schedule"), Summary: resultRows}, nil, "menu.back")
}

func menuMaintenanceScheduleInstallArgs(root string, saved schedule.Config, domain, webroot, certRel, keyRel string) ([]string, error) {
	args := []string{"install", "--json",
		"--interval", strconv.Itoa(saved.IntervalSeconds),
		"--geodata-url", saved.GeodataURL,
		"--cert-domain", domain,
		"--cert-webroot", webroot,
		"--cert-out", certRel,
		"--cert-key-out", keyRel,
	}
	if saved.ACMEDirectory == schedule.ACMEProductionDirectory {
		args = append(args, "--acme-production")
	} else if saved.ACMEDirectory != "" && saved.ACMEDirectory != schedule.ACMEStagingDirectory {
		args = append(args, "--acme-directory", saved.ACMEDirectory)
	} else if saved.ACMEDirectory == schedule.ACMEStagingDirectory && os.Getenv("IDLELEO_ACME_DIRECTORY") != "" {
		// LoadConfig fills the staging default even when the file has no explicit
		// directory. Preserve the CLI's documented environment override only in
		// that case; an explicitly saved staging endpoint must win.
		var raw struct {
			ACMEDirectory string `json:"acmeDirectory"`
		}
		body, readErr := os.ReadFile(filepath.Join(root, schedule.ConfigRel))
		if readErr != nil {
			return nil, readErr
		}
		if err := json.Unmarshal(body, &raw); err != nil {
			return nil, err
		}
		if raw.ACMEDirectory == "" {
			args = append(args, "--acme-directory", os.Getenv("IDLELEO_ACME_DIRECTORY"))
		}
	}
	if saved.ACMEEmail != "" {
		args = append(args, "--acme-email", saved.ACMEEmail)
	}
	if saved.AlertWebhook != "" {
		args = append(args, "--alert-webhook", saved.AlertWebhook)
	}
	return args, nil
}

func menuMaintenanceScheduleRemove(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, onlyJob string) {
	status, err := schedule.Status(ctx, cfg.root)
	jobs := strings.Join(schedule.Jobs, ", ")
	statusWarning := ""
	if err != nil {
		// Remove only deletes units; it never needs a valid jobs.json. A broken
		// config must not make the timer impossible to disable from the menu.
		statusWarning = i18n.T(cfg.lang, "menu.maintenance.schedule.statusUnreadable")
	} else if len(status.Jobs) > 0 {
		jobs = strings.Join(status.Jobs, ", ")
	}
	rows := []menuRow{
		{Text: i18n.T(cfg.lang, "menu.maintenance.schedule.remove.impact"), Tone: menuToneWarning, Wrap: true, Card: true},
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.schedule.jobs"), jobs), Tone: menuToneNormal, Wrap: true, Card: true},
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.schedule.timerState"), sanitizeMenuText(status.Timer), status.Installed), Tone: menuToneMuted, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.maintenance.schedule.remove.configKept"), Tone: menuToneMuted, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Wrap: true, Card: true},
	}
	if statusWarning != "" {
		rows = append(rows, menuRow{Text: statusWarning, Tone: menuToneWarning, Wrap: true, Card: true})
	}
	if onlyJob != "" {
		rows = append(rows,
			menuRow{Text: i18n.T(cfg.lang, "menu.maintenance.schedule.fullRemoveNote"), Tone: menuToneWarning, Wrap: true, Card: true},
			menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.schedule.selectedJob"), onlyJob), Tone: menuToneMuted, Wrap: true, Card: true},
		)
	}
	if !menuConfirmPage(ctx, scanner, opts, cfg, menuMaintenanceConfirmPage(cfg, "menu.action.schedule", rows)) || ctx.Err() != nil {
		menuMaintenanceCancelled(ctx, scanner, opts, cfg, "menu.action.schedule")
		return
	}
	args := []string{"remove", "--json"}
	if cfg.root != "/" || host.InContainer() {
		args = append(args, "--container")
	}
	code, raw, errRaw := menuDispatchJSONErr(ctx, opts, cfg, "schedule", args)
	if code != 0 {
		menuMaintenanceCommandFailure(ctx, scanner, opts, cfg, "menu.action.schedule", raw, errRaw)
		return
	}
	var report struct {
		Actions []string `json:"actions"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.action.schedule", "menu.backup.result.invalidReport")
		return
	}
	resultRows := []menuRow{
		{Text: i18n.T(cfg.lang, "menu.maintenance.schedule.remove.completed"), Tone: menuToneSuccess, Wrap: true, Card: true},
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.schedule.remove.actions"), len(report.Actions)), Tone: menuToneMuted, Wrap: true, Card: true},
	}
	if status.Installed && cfg.root == "/" && len(report.Actions) == 0 {
		// Remove ignores systemctl disable errors after attempting it. Do not
		// claim the timer stopped when the core returned no stop action.
		resultRows = append(resultRows, menuRow{Text: i18n.T(cfg.lang, "menu.maintenance.schedule.remove.verifyTimer"), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.action.schedule"), Summary: resultRows}, nil, "menu.back")
}

// menuMaintenanceUnsupported is used only for a core capability that genuinely
// cannot run on this root. Per-job toggle routes intentionally map to the full
// timer install/remove flow with that broader impact shown before confirmation.
// menuScheduleStatusPage presents scheduler facts as a human status summary.
// Job IDs and timer state remain stable machine values inside an otherwise
// localized page; the original `schedule status` CLI is unchanged.
func menuScheduleStatusPage(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, geodataOnly bool) {
	code, raw, errRaw := menuDispatchJSONErr(ctx, opts, cfg, "schedule", []string{"status", "--json"})
	var report menuScheduleStatusReport
	rows := []menuRow{}
	if code != 0 || json.Unmarshal(raw, &report) != nil || report.SchemaVersion == 0 {
		detail := menuFailureDetail(raw, errRaw)
		if detail == "" {
			detail = i18n.T(cfg.lang, "menu.maintenance.schedule.statusUnreadable")
		}
		rows = append(rows, menuRow{Text: detail, Tone: menuToneWarning, Wrap: true, Card: true})
	} else {
		stateKey := "menu.maintenance.schedule.status.notInstalled"
		tone := menuToneWarning
		if report.Installed {
			stateKey = "menu.maintenance.schedule.status.installed"
			tone = menuToneSuccess
		}
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, stateKey, sanitizeMenuText(report.Timer)), Tone: tone, Wrap: true, Card: true})
		if report.IntervalSeconds > 0 {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.maintenance.schedule.interval", report.IntervalSeconds), Tone: menuToneMuted, Wrap: true, Card: true})
		}
		if len(report.Jobs) > 0 {
			jobs := report.Jobs
			if geodataOnly {
				enabled := menuHasChangedField(jobs, "geodata-refresh")
				key := "menu.geodata.schedule.noRefresh"
				if enabled {
					key = "menu.geodata.schedule.configured"
				}
				rows = append(rows, menuRow{Text: i18n.T(cfg.lang, key), Tone: menuToneNormal, Wrap: true, Card: true})
			} else {
				rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.maintenance.schedule.jobs", strings.Join(jobs, ", ")), Tone: menuToneMuted, Wrap: true, Card: true})
			}
		}
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.maintenance.schedule.noApply"), Tone: menuToneMuted, Wrap: true, Card: true})
		for _, degraded := range report.DegradedJobs {
			rows = append(rows, menuRow{Text: sanitizeMenuText(degraded), Tone: menuToneWarning, Wrap: true, Card: true})
		}
	}
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.action.schedule"), Summary: rows}, nil, "menu.back")
}

func menuMaintenanceUnsupported(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, titleKey, messageKey string) {
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, titleKey), Summary: []menuRow{
		{Text: i18n.T(cfg.lang, messageKey), Tone: menuToneWarning, Wrap: true, Card: true},
	}}, nil, "menu.back")
}

func menuMaintenanceChooseArchive(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, titleKey string) (string, bool) {
	listing := menuMaintenanceListArchives(cfg.root)
	if listing.Err != nil {
		menuMaintenanceReportFailure(ctx, scanner, opts, cfg, titleKey, "menu.maintenance.archive.dirUnreadable")
		return "", false
	}
	page := 0
	for {
		if ctx.Err() != nil {
			return "", false
		}
		start := page * menuMaintenanceArchivePageSize
		end := start + menuMaintenanceArchivePageSize
		if end > len(listing.Archives) {
			end = len(listing.Archives)
		}
		rows := []menuRow{}
		if len(listing.Archives) == 0 {
			rows = append(rows,
				menuRow{Text: i18n.T(cfg.lang, "menu.maintenance.archive.none"), Tone: menuToneWarning, Wrap: true, Card: true},
				menuRow{Text: i18n.T(cfg.lang, "menu.restore.archivePrompt"), Tone: menuToneMuted, Wrap: true, Card: true},
				menuRow{Text: i18n.T(cfg.lang, "menu.maintenance.archive.advancedHint"), Tone: menuToneMuted, Wrap: true, Card: true},
			)
		} else {
			// Keep the legacy archive prompt as the accessible description only
			// when there is a list to choose from; an empty directory must not
			// ask for a number that cannot exist.
			rows = append(rows,
				menuRow{Text: i18n.T(cfg.lang, "menu.restore.archivePrompt"), Tone: menuToneNormal, Wrap: true, Card: true},
				menuRow{Text: i18n.T(cfg.lang, "menu.maintenance.archive.chooseHint"), Tone: menuToneMuted, Wrap: true, Card: true},
			)
		}
		for i := start; i < end; i++ {
			item := listing.Archives[i]
			label := fmt.Sprintf("%d  %s", i-start+1, sanitizeMenuText(item.Name))
			detail := fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.archive.item"), item.Size, item.ModTime.UTC().Format(time.RFC3339))
			rows = append(rows, menuRow{Text: label + "\n" + detail, Tone: menuToneAction, Wrap: true, Card: true})
		}
		if page > 0 {
			rows = append(rows, menuRow{Text: "P  " + i18n.T(cfg.lang, "menu.maintenance.archive.previousPage"), Tone: menuToneShortcut})
		}
		if end < len(listing.Archives) {
			rows = append(rows, menuRow{Text: "N  " + i18n.T(cfg.lang, "menu.maintenance.archive.nextPage"), Tone: menuToneShortcut})
		}
		rows = append(rows, menuRow{Text: fmt.Sprintf("A  %s", i18n.T(cfg.lang, "menu.maintenance.archive.advanced")), Tone: menuToneMuted, Wrap: true, Card: true})
		pageUI := menuPage{
			Title:          i18n.T(cfg.lang, titleKey),
			Summary:        rows,
			Footer:         []menuRow{{Text: "0  " + i18n.T(cfg.lang, "menu.cancel"), Tone: menuToneShortcut}},
			OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
			Prompt:         i18n.T(cfg.lang, "menu.maintenance.archive.prompt"),
		}
		if len(listing.Archives) == 0 {
			pageUI.Prompt = i18n.T(cfg.lang, "menu.maintenance.archive.promptEmpty")
		}
		caps := detectMenuTerminalCaps(opts.In, opts.Out)
		caps.Rows = max(1, caps.Rows-1)
		renderTerminalMenuPage(opts.Out, caps, pageUI)
		writeMenuPrompt(opts.Out, caps, pageUI.Prompt)
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return "", false
		}
		rawChoice := strings.TrimSpace(line)
		choice := strings.ToLower(menuASCIIDecimalDigits(rawChoice))
		switch choice {
		case "0":
			menuRenderCancelled(opts, cfg)
			return "", false
		case "a":
			return menuMaintenanceReadAdvancedArchive(ctx, scanner, opts, cfg, titleKey)
		case "n":
			if end < len(listing.Archives) {
				page++
				continue
			}
		case "p":
			if page > 0 {
				page--
				continue
			}
		}
		index, err := menuAtoi(choice)
		if err == nil && index >= 1 && index <= end-start {
			item := listing.Archives[start+index-1]
			// Do not follow a replacement symlink between listing and use. The
			// archive core also opens files safely, but this keeps the selection
			// bound to the regular file that was displayed.
			fi, statErr := os.Lstat(item.Path)
			if statErr == nil && fi.Mode().IsRegular() && fi.Size() == item.Size {
				return item.Path, true
			}
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.maintenance.archive.changed"))
			listing = menuMaintenanceArchiveListingFor(cfg.root)
			page = 0
			continue
		}
		if err != nil && choice != "" {
			// Compatibility for the original menu's direct-path input. It is not
			// the default workflow and "A" opens the labelled advanced field; an
			// arbitrary token is accepted only when it names an existing regular
			// file. Absolute host paths are intentionally checked as supplied:
			// tests and advanced operators may keep archives outside root.
			if resolved, ok := menuMaintenanceExistingArchivePath(cfg.root, rawChoice); ok {
				return resolved, true
			}
		}
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
	}
}

// menuMaintenanceExistingArchivePath accepts either an absolute archive path
// (including the existing advanced workflow) or a path relative to the managed
// root. It never follows a symlink: the archive must itself be a regular file.
func menuMaintenanceExistingArchivePath(root, value string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, "\x00\r\n") {
		return "", false
	}
	candidates := []string{value}
	if !filepath.IsAbs(value) && root != "/" && root != "" {
		candidates = append(candidates, menuMaintenanceAbsFromRoot(root, value))
	}
	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		if fi, err := os.Lstat(candidate); err == nil && fi.Mode().IsRegular() {
			return candidate, true
		}
	}
	return "", false
}

func menuMaintenanceReadAdvancedArchive(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, titleKey string) (string, bool) {
	value, ok := menuReadInputPage(ctx, scanner, opts, cfg, func(c config) menuInputPage {
		return menuInputPage{
			Title:      i18n.T(c.lang, titleKey),
			Breadcrumb: i18n.T(c.lang, "menu.maintenance.archive.advanced"),
			Summary:    []menuRow{{Text: i18n.T(c.lang, "menu.maintenance.archive.advancedHint"), Tone: menuToneMuted, Wrap: true, Card: true}},
			Prompt:     i18n.T(c.lang, "menu.prompt.archive"),
		}
	})
	if !ok {
		return "", false
	}
	path, ok := menuMaintenanceExistingArchivePath(cfg.root, value)
	if !ok {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.maintenance.archive.invalidPath"))
		return "", false
	}
	return path, true
}

func menuMaintenanceListArchives(root string) menuMaintenanceArchiveListing {
	return menuMaintenanceArchiveListingFor(root)
}

func menuMaintenanceArchiveListingFor(root string) menuMaintenanceArchiveListing {
	paths, err := host.NewPaths(root)
	if err != nil {
		return menuMaintenanceArchiveListing{Err: err}
	}
	dir, err := paths.Join("etc/idleleo/backup", false)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return menuMaintenanceArchiveListing{}
		}
		return menuMaintenanceArchiveListing{Err: err}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return menuMaintenanceArchiveListing{}
		}
		return menuMaintenanceArchiveListing{Err: err}
	}
	archives := []menuMaintenanceArchive{}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(strings.ToLower(name), ".tar.gz") || strings.HasPrefix(name, ".") {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil || !info.Mode().IsRegular() {
			continue
		}
		archives = append(archives, menuMaintenanceArchive{
			Name: name, Path: filepath.Join(dir, name), Size: info.Size(), ModTime: info.ModTime(),
		})
	}
	sort.Slice(archives, func(i, j int) bool {
		if archives[i].ModTime.Equal(archives[j].ModTime) {
			return archives[i].Name > archives[j].Name
		}
		return archives[i].ModTime.After(archives[j].ModTime)
	})
	return menuMaintenanceArchiveListing{Archives: archives}
}

func menuMaintenanceCertDefaultsFor(cfg config, data menuDailyData) menuMaintenanceCertDefaults {
	defaults := menuMaintenanceCertDefaults{
		Webroot: menuMaintenanceAbsFromRoot(cfg.root, menuMaintenanceDefaultWebrootRel),
		CertRel: menuMaintenanceCertRel,
		KeyRel:  menuMaintenanceKeyRel,
	}
	scheduled, err := schedule.LoadConfig(cfg.root)
	if err != nil {
		defaults.Err = err
		return defaults
	}
	defaults.Domain = strings.TrimSpace(scheduled.CertDomain)
	defaults.ACMEDirectory = scheduled.ACMEDirectory
	if scheduled.CertWebroot != "" {
		defaults.Webroot = menuMaintenanceAbsFromRoot(cfg.root, scheduled.CertWebroot)
	}
	// cert-out/key-out stay at the managed defaults for interactive issuance.
	// An existing custom renewal pair remains visible to `cert status` and the
	// scheduler, but the menu must not silently overwrite a third-party path.
	// The advanced CLI retains explicit --cert-out/--key-out for that case.
	if defaults.Domain == "" && data.TLS.State == menuDataKnown && data.TLS.Value == "TLS" {
		// ServerNames on Reality is a camouflage SNI, not necessarily an ACME
		// domain. Only TLS topology may use it as a prefill; otherwise leave the
		// field blank for the operator.
		if metadata, ok := menuMaintenanceLoadMetadata(cfg.root); ok && metadata.Install != nil {
			for _, name := range metadata.Install.ServerNames {
				if menuMaintenanceLooksLikeDomain(name) {
					defaults.Domain = name
					break
				}
			}
		}
	}
	return defaults
}

func menuMaintenanceLoadMetadata(root string) (store.Metadata, bool) {
	paths, err := host.NewPaths(root)
	if err != nil {
		return store.Metadata{}, false
	}
	metadata, _, err := store.LoadMetadata(paths)
	return metadata, err == nil
}

func menuMaintenanceLooksLikeDomain(value string) bool {
	value = strings.TrimSpace(value)
	return value != "" && !strings.ContainsAny(value, " /\\") && strings.Contains(value, ".")
}

func menuMaintenanceReadDomain(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, initial string) (string, bool) {
	value := initial
	for {
		raw, ok := readDefault(ctx, scanner, opts, cfg, "menu.prompt.certDomain", value)
		if !ok || ctx.Err() != nil {
			return "", false
		}
		if menuMaintenanceLooksLikeDomain(raw) {
			return raw, true
		}
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		value = initial
	}
}

func menuMaintenanceChooseCA(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) (bool, bool) {
	rows := []menuRow{
		{Text: i18n.T(cfg.lang, "menu.maintenance.cert.ca.intro"), Tone: menuToneWarning, Wrap: true, Card: true},
		{Text: "1  " + i18n.T(cfg.lang, "menu.maintenance.cert.ca.stagingChoice"), Tone: menuToneAction, Wrap: true, Card: true},
		{Text: "2  " + i18n.T(cfg.lang, "menu.maintenance.cert.ca.productionChoice"), Tone: menuToneAction, Wrap: true, Card: true},
		{Text: "0  " + i18n.T(cfg.lang, "menu.cancel"), Tone: menuToneShortcut},
	}
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	page := menuPage{Title: i18n.T(cfg.lang, "menu.action.certIssue"), Summary: rows, OverflowNotice: i18n.T(cfg.lang, "menu.overflow"), Prompt: i18n.T(cfg.lang, "menu.maintenance.cert.ca.prompt")}
	renderTerminalMenuPage(opts.Out, caps, page)
	for {
		writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.maintenance.cert.ca.prompt"))
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return false, false
		}
		switch strings.TrimSpace(line) {
		case "1", "":
			return false, true
		case "2":
			return true, true
		case "0":
			menuRenderCancelled(opts, cfg)
			return false, false
		default:
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		}
	}
}

func menuMaintenanceCertArgs(domain, webroot, certRel, keyRel string) []string {
	return []string{
		"--domain", domain,
		"--webroot", webroot,
		"--cert-out", menuMaintenanceAbsFromRoot("/", certRel),
		"--key-out", menuMaintenanceAbsFromRoot("/", keyRel),
	}
}

func menuMaintenanceAbsFromRoot(root, rel string) string {
	rel = strings.TrimSpace(filepath.ToSlash(rel))
	if filepath.IsAbs(rel) {
		if root == "/" || root == "" {
			return filepath.Clean(rel)
		}
		clean := filepath.Clean(rel)
		if clean == "/" || strings.HasPrefix(clean, "/../") {
			return ""
		}
		return filepath.Join(root, strings.TrimPrefix(clean, "/"))
	}
	clean := filepath.Clean(rel)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return ""
	}
	return filepath.Join(root, clean)
}

func menuMaintenanceChangedCount(changes []backup.Change) int {
	count := 0
	for _, change := range changes {
		if change.Action == "replace" || change.Action == "add" {
			count++
		}
	}
	return count
}

func menuMaintenanceChangeText(lang string, change backup.Change) string {
	key := "menu.maintenance.restore.change.unchanged"
	switch change.Action {
	case "add":
		key = "menu.maintenance.restore.change.add"
	case "replace":
		key = "menu.maintenance.restore.change.replace"
	}
	return fmt.Sprintf(i18n.T(lang, key), sanitizeMenuText(change.Path))
}

func menuMaintenanceYesNo(lang string, value bool) string {
	if value {
		return i18n.T(lang, "menu.certStatus.yes")
	}
	return i18n.T(lang, "menu.certStatus.no")
}

func menuMaintenanceConfirmPage(cfg config, titleKey string, rows []menuRow) menuPage {
	return menuPage{
		Title:   i18n.T(cfg.lang, titleKey),
		Summary: rows,
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
			{Text: "1  " + i18n.T(cfg.lang, "menu.confirm.yes"), Tone: menuToneAction},
			{Text: "0  " + i18n.T(cfg.lang, "menu.cancel"), Tone: menuToneShortcut},
		}}},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
}

func menuMaintenanceCancelled(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, titleKey string) {
	menuRenderCancelled(opts, cfg)
	// A confirmation decline is already terminal. Do not consume another input
	// line here: the main menu loop owns the next navigation command.
	_ = ctx
	_ = scanner
	_ = titleKey
}

func menuMaintenanceWarningText(lang, warning string) string {
	clean := strings.TrimSpace(warning)
	switch clean {
	case "update lock is held by another process":
		return i18n.T(lang, "menu.backup.warning.updateLocked")
	case "recovered before any file was replaced":
		return i18n.T(lang, "menu.backup.warning.recoveredBeforeReplace")
	case "service restart and unit rebuild are skipped for a sandbox root":
		return i18n.T(lang, "menu.backup.warning.sandboxServicesSkipped")
	}
	if detail, ok := strings.CutPrefix(clean, "recovery rollback failed: "); ok {
		return fmt.Sprintf(i18n.T(lang, "menu.backup.warning.recoveryRollbackFailed"), menuBoundedTechnicalDetail(detail, 320))
	}
	if detail, ok := strings.CutPrefix(clean, "service apply failed: "); ok {
		return fmt.Sprintf(i18n.T(lang, "menu.backup.warning.serviceApplyFailed"), menuBoundedTechnicalDetail(detail, 320))
	}
	if state, ok := strings.CutPrefix(clean, "unknown restore journal state: "); ok {
		return fmt.Sprintf(i18n.T(lang, "menu.backup.warning.unknownState"), sanitizeMenuText(state))
	}
	return sanitizeMenuText(clean)
}

func menuMaintenanceWarningRows(lang string, warnings []string) []menuRow {
	rows := []menuRow{}
	for _, warning := range warnings {
		if strings.TrimSpace(warning) != "" {
			rows = append(rows, menuRow{Text: menuMaintenanceWarningText(lang, warning), Tone: menuToneWarning, Wrap: true, Card: true})
		}
	}
	return rows
}

func menuMaintenanceFailurePage(cfg config, titleKey string, raw, errRaw []byte) menuPage {
	detail := menuFailureDetail(raw, errRaw)
	if detail == "" {
		detail = i18n.T(cfg.lang, "menu.unknown")
	}
	return menuPage{Title: i18n.T(cfg.lang, titleKey), Summary: []menuRow{
		{Text: i18n.T(cfg.lang, "menu.maintenance.result.failed"), Tone: menuToneError, Wrap: true, Card: true},
		{Text: sanitizeMenuText(menuFirstLine(detail)), Tone: menuToneMuted, Wrap: true, Card: true},
	}}
}

func menuMaintenanceCommandFailure(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, titleKey string, raw, errRaw []byte) {
	menuShowResult(ctx, scanner, opts, cfg, menuMaintenanceFailurePage(cfg, titleKey, raw, errRaw), nil, "menu.back")
}

func menuMaintenanceReportFailure(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, titleKey, messageKey string) {
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, titleKey), Summary: []menuRow{
		{Text: i18n.T(cfg.lang, messageKey), Tone: menuToneError, Wrap: true, Card: true},
	}}, nil, "menu.back")
}
