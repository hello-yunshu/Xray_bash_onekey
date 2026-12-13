package cli

import (
	"bufio"
	"context"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/legacybridge"
)

func menuBridgeAuditTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, data menuDailyData) {
	cfg = menuSessionConfig(cfg)
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		audit, err := legacybridge.AuditMigration(cfg.root)
		if err != nil || audit.SchemaVersion != 1 {
			menuMaintenanceReportFailure(ctx, scanner, opts, cfg, "menu.action.migrationAudit", "menu.bridge.unavailable")
			return
		}
		options := []menuResultOption{
			{Key: "2", LabelKey: "menu.bridge.findings"},
			{Key: "M", LabelKey: "menu.bridge.openMigration"},
			{Key: "R", LabelKey: "menu.doctor.recheck"},
			{Key: "D", LabelKey: "menu.port.result.runDiagnostics"},
		}
		action := menuShowResult(ctx, scanner, opts, cfg, menuPage{
			Title:      i18n.T(cfg.lang, "menu.bridge.title"),
			Breadcrumb: i18n.T(cfg.lang, "menu.group.migrationRepair"),
			Summary:    menuBridgeAuditSummaryRows(cfg.lang, audit),
		}, options, "menu.back")
		switch action {
		case "2":
			menuShowPaginatedResult(ctx, scanner, opts, cfg, func(c config) menuPage {
				return menuPage{Title: i18n.T(c.lang, "menu.bridge.title"), Breadcrumb: i18n.T(c.lang, "menu.group.migrationRepair"), Summary: menuBridgeAuditDetailRows(c.lang, audit)}
			}, "menu.back", false)
		case "M":
			menuMigrationTask(ctx, scanner, opts, cfg, data)
		case "R":
			continue
		case "D":
			menuDoctorTask(ctx, scanner, opts, cfg)
		default:
			return
		}
	}
}

func menuBridgeAuditSummaryRows(lang string, audit legacybridge.Audit) []menuRow {
	verdict := menuBridgeVerdict(lang, audit.Verdict)
	tone := menuBridgeVerdictTone(audit.Verdict)
	blocks, fixes, warns := menuBridgeFindingCounts(audit.Findings)
	role := menuBridgeRole(lang, audit.Role)
	rows := []menuRow{
		{Text: i18n.T(lang, "menu.bridge.verdict", verdict), Tone: tone, Wrap: true, Card: true},
		{Text: i18n.T(lang, "menu.bridge.topology", role, menuBridgeTLS(lang, audit.TLS), menuBridgeTransport(lang, audit.Transport), audit.UserCount), Tone: menuToneNormal, Wrap: true, Card: true},
		{Text: i18n.T(lang, "menu.bridge.findingCounts", blocks, fixes, warns), Tone: menuToneMuted, Wrap: true, Card: true},
		{Text: i18n.T(lang, "menu.bridge.customLine", menuBridgeBoolCount(audit.CustomDNS), menuBridgeBoolCount(audit.CustomRouting), menuBridgeBoolCount(audit.CustomOutbounds), len(audit.CustomItems)), Tone: menuToneMuted, Wrap: true, Card: true},
	}
	if audit.CertRenewal.InventoryComplete {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.bridge.certComplete", len(audit.CertRenewal.OtherRenewalWriters), len(audit.CertRenewal.Blockers)), Tone: menuToneNormal, Wrap: true, Card: true})
	} else {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.bridge.certIncomplete"), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	if len(audit.PermissionFixes) > 0 {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.bridge.permissionFixes", len(audit.PermissionFixes)), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	return rows
}

func menuBridgeAuditDetailRows(lang string, audit legacybridge.Audit) []menuRow {
	blocks, fixes, warns := menuBridgeFindingCounts(audit.Findings)
	rows := []menuRow{
		{Text: i18n.T(lang, "menu.bridge.verdict", menuBridgeVerdict(lang, audit.Verdict)), Tone: menuBridgeVerdictTone(audit.Verdict), Wrap: true, Card: true},
		{Text: i18n.T(lang, "menu.bridge.findingCounts", blocks, fixes, warns), Tone: menuToneMuted, Wrap: true, Card: true},
	}
	if len(audit.Findings) == 0 {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.bridge.noFindings"), Tone: menuToneNormal, Wrap: true, Card: true})
	}
	for _, finding := range audit.Findings {
		severity := menuBridgeSeverity(lang, finding.Severity)
		code := menuBridgeFindingCode(lang, finding.Code)
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.bridge.findingLine", severity, code), Tone: menuBridgeFindingTone(finding.Severity), Wrap: true, Card: true})
	}
	if len(audit.CertRenewal.Blockers) > 0 {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.bridge.certBlockerCount", len(audit.CertRenewal.Blockers)), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	return rows
}

func menuBridgeFindingCounts(findings []legacybridge.Finding) (blocks, fixes, warns int) {
	for _, finding := range findings {
		switch finding.Severity {
		case "block":
			blocks++
		case "fix":
			fixes++
		case "warn":
			warns++
		}
	}
	return
}

func menuBridgeVerdictTone(verdict string) menuTone {
	switch verdict {
	case legacybridge.VerdictConvertible:
		return menuToneSuccess
	case legacybridge.VerdictNeedsFix:
		return menuToneWarning
	case legacybridge.VerdictBlocked:
		return menuToneError
	default:
		return menuToneWarning
	}
}

func menuBridgeFindingCode(lang, code string) string {
	code = menuFirstLine(code)
	if code == "" {
		return i18n.T(lang, "menu.unknown")
	}
	if strings.HasPrefix(code, "permissions-") {
		return "permissions-managed-path"
	}
	if len(code) > 64 {
		return "unclassified-finding"
	}
	for _, r := range code {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("-_.", r) {
			continue
		}
		return "unclassified-finding"
	}
	return code
}

func menuBridgeVerdict(lang, verdict string) string {
	switch verdict {
	case legacybridge.VerdictConvertible:
		return i18n.T(lang, "menu.bridge.verdict.convertible")
	case legacybridge.VerdictNeedsFix:
		return i18n.T(lang, "menu.bridge.verdict.needsFix")
	case legacybridge.VerdictBlocked:
		return i18n.T(lang, "menu.bridge.verdict.blocked")
	default:
		return i18n.T(lang, "menu.bridge.verdict.unknown")
	}
}

func menuBridgeSeverity(lang, severity string) string {
	switch severity {
	case "block":
		return i18n.T(lang, "menu.bridge.severity.block")
	case "fix":
		return i18n.T(lang, "menu.bridge.severity.fix")
	case "warn":
		return i18n.T(lang, "menu.bridge.severity.warn")
	default:
		return i18n.T(lang, "menu.bridge.severity.unknown")
	}
}

func menuBridgeFindingTone(severity string) menuTone {
	switch severity {
	case "block":
		return menuToneError
	case "fix", "warn":
		return menuToneWarning
	default:
		return menuToneMuted
	}
}

func menuBridgeRole(lang, role string) string {
	switch {
	case strings.EqualFold(role, "node"):
		return i18n.T(lang, "menu.role.node")
	case strings.EqualFold(role, "relay"):
		return i18n.T(lang, "menu.role.relay")
	default:
		return i18n.T(lang, "menu.unknown")
	}
}

func menuBridgeTLS(lang, value string) string {
	switch value {
	case "Reality", "TLS", "None":
		return value
	default:
		return i18n.T(lang, "menu.unknown")
	}
}

func menuBridgeTransport(lang, value string) string {
	switch value {
	case "raw", "multi", "none", "stream", "onlyws", "onlygrpc", "onlyxhttp", "wsxhttp", "ws", "grpc", "xhttp", "tcp":
		return value
	default:
		return i18n.T(lang, "menu.unknown")
	}
}

func menuBridgeBoolCount(value bool) int {
	if value {
		return 1
	}
	return 0
}
