package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/deploy"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

// menuConfigEditField is one editable common transport field. The menu offers
// only the fields the recorded topology actually uses; high-risk editing
// (private keys, short IDs, fingerprints) stays on the documented CLI path.
type menuConfigEditField struct {
	Key      string
	LabelKey string
	Flag     string
	Prompt   string
	Current  string
}

// menuConfigEditTask implements "edit common transport and domain" on top of
// the existing `xray config edit` transaction: typed preview, explicit
// confirmation with a default cancel, and a result page that separates the
// committed configuration from an unverified client connection.
func menuConfigEditTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, data menuDailyData) {
	if data.Installation.State != menuDataKnown {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
		return
	}
	if data.Transport.State != menuDataKnown && data.TLS.State != menuDataKnown {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
		return
	}
	fields := menuConfigEditFields(data)
	if len(fields) == 0 {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.edit.unsupported"))
		return
	}
	for {
		cfg = menuSessionConfig(cfg)
		caps := detectMenuTerminalCaps(opts.In, opts.Out)
		caps.Rows = max(1, caps.Rows-1)
		rows := make([]menuRow, 0, len(fields)+1)
		if data.Transport.State == menuDataKnown {
			rows = append(rows, menuLocalizedFieldRow(cfg.lang, "menu.transport", sanitizeMenuText(data.Transport.Value), menuToneMuted))
		}
		for i, field := range fields {
			label := fmt.Sprintf("%d  %s", i+1, i18n.T(cfg.lang, field.LabelKey))
			if field.Current != "" {
				label += "  ·  " + sanitizeMenuText(field.Current)
			}
			rows = append(rows, menuRow{Text: label, Tone: menuToneAction})
		}
		renderTerminalMenuPage(opts.Out, caps, menuPage{
			Title:          i18n.T(cfg.lang, "menu.action.editConfig"),
			Summary:        []menuRow{{Text: i18n.T(cfg.lang, "menu.edit.choose"), Tone: menuToneNormal, Card: true, Wrap: true}},
			Sections:       []menuSection{{SeparatorBefore: true, Rows: rows}},
			Footer:         menuShortcutRows(cfg.lang, caps, "0", "menu.cancel"),
			Prompt:         i18n.T(cfg.lang, "menu.prompt"),
			OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
		})
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return
		}
		choice := menuASCIIDecimalDigits(strings.TrimSpace(line))
		if choice == "0" || choice == "b" || choice == "back" {
			return
		}
		// The footer advertises "? Help" and "L Language"; both return to this
		// same chooser so the field list survives the detour.
		if next, handled := menuTaskNavKeys(ctx, scanner, opts, cfg, choice, func() menuPage {
			return menuPage{
				Breadcrumb: i18n.T(cfg.lang, "menu.action.editConfig"),
				Summary: []menuRow{
					menuHelpNote(cfg.lang, "menu.edit.choose"),
					menuHelpNote(cfg.lang, "menu.edit.impact"),
				},
			}
		}); handled {
			cfg = next
			continue
		}
		index, err := menuAtoi(choice)
		if err != nil || index < 1 || index > len(fields) {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
			continue
		}
		field := fields[index-1]
		if field.Key == "reality-shortids" {
			if !menuRealityShortIDsTask(ctx, scanner, opts, cfg) {
				return
			}
			return
		}
		if !menuConfigEditRun(ctx, scanner, opts, cfg, field) {
			return
		}
		return
	}
}

// menuConfigEditFields reports the fields this topology can change from the
// menu. A Reality install has no X.509 domain: its client-visible name is the
// camouflage SNI, so that is what the domain entry edits there.
func menuConfigEditFields(data menuDailyData) []menuConfigEditField {
	transport := ""
	if data.Transport.State == menuDataKnown {
		transport = strings.ToLower(strings.TrimSpace(data.Transport.Value))
	}
	tls := ""
	if data.TLS.State == menuDataKnown {
		tls = strings.ToLower(strings.TrimSpace(data.TLS.Value))
	}
	fields := make([]menuConfigEditField, 0, 4)
	// reality-balance supports only the raw Reality inbound. Offering a
	// transport conversion here would lead to a predictable dry-run rejection
	// and exposes unsupported topology choices instead of hiding them.
	balance := data.BalanceRole == "primary" || data.BalanceRole == "secondary"
	if !balance {
		fields = append(fields, menuConfigEditField{
			Key: "transport", LabelKey: "menu.transport", Flag: "--transport",
			Prompt: "menu.edit.transportPrompt", Current: transport,
		})
	}
	switch {
	case tls == "tls":
		fields = append(fields, menuConfigEditField{
			Key: "domain", LabelKey: "menu.edit.field.domain", Flag: "--domain",
			Prompt: "menu.edit.domainPrompt",
		})
	case strings.Contains(tls, "reality"):
		fields = append(fields, menuConfigEditField{
			Key: "domain", LabelKey: "menu.edit.field.serverName", Flag: "--server-names",
			Prompt: "menu.edit.serverNamePrompt",
		})
	}
	if !balance && (strings.Contains(transport, "ws") || transport == "") {
		fields = append(fields, menuConfigEditField{
			Key: "ws-path", LabelKey: "menu.edit.field.wsPath", Flag: "--ws-path",
			Prompt: "menu.edit.pathPrompt",
		})
	}
	if !balance && (strings.Contains(transport, "xhttp") || transport == "") {
		fields = append(fields, menuConfigEditField{
			Key: "xhttp-path", LabelKey: "menu.edit.field.xhttpPath", Flag: "--xhttp-path",
			Prompt: "menu.edit.pathPrompt",
		})
	}
	if !balance && transport == "grpc" {
		fields = append(fields, menuConfigEditField{
			Key: "grpc-service", LabelKey: "menu.edit.field.grpcService", Flag: "--grpc-service-name",
			Prompt: "menu.edit.grpcServicePrompt",
		})
	}
	if !balance && strings.Contains(tls, "reality") {
		fields = append(fields, menuConfigEditField{
			Key: "reality-shortids", LabelKey: "menu.reality.shortIds.manage", Flag: "--short-id-list",
		})
	}
	if !balance {
		fields = append(fields, menuConfigEditField{
			Key: "uuid5", LabelKey: "menu.edit.field.uuid5", Flag: "--uuid5", Prompt: "menu.edit.uuid5Prompt",
		})
	}
	return fields
}

func menuConfigEditValidate(field menuConfigEditField, lang string) func(string) string {
	return func(value string) string {
		switch field.Key {
		case "transport":
			switch strings.ToLower(value) {
			case "ws", "grpc", "xhttp", "raw":
				return ""
			}
			return i18n.T(lang, "menu.edit.transportInvalid")
		case "domain", "server-name":
			return menuValidateDomain(value, lang)
		case "grpc-service":
			if xraycfg.ValidateGRPCServiceName(value) != nil {
				return i18n.T(lang, "menu.edit.grpcServiceInvalid")
			}
			return ""
		case "uuid5":
			if len([]rune(value)) > 30 {
				return i18n.T(lang, "menu.edit.uuid5Invalid")
			}
			return ""
		default:
			if !strings.HasPrefix(value, "/") {
				return i18n.T(lang, "menu.edit.pathInvalid")
			}
			return ""
		}
	}
}

func menuValidateDomain(value, lang string) string {
	if len(value) < 3 || len(value) > 253 || !strings.Contains(value, ".") || strings.ContainsAny(value, " /:@") {
		return i18n.T(lang, "menu.edit.domainInvalid")
	}
	return ""
}

// menuConfigEditRun performs one field change and returns true when the caller
// should stay on the task loop (retry after a failed apply).
func menuConfigEditRun(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, field menuConfigEditField) bool {
	// Rebuilt per frame: the footer offers "L Change language", so the field
	// label, impact note and prompt have to follow the chosen language.
	value, ok := menuReadInputPage(ctx, scanner, opts, cfg, func(c config) menuInputPage {
		summary := []menuRow{}
		if field.Current != "" {
			summary = append(summary, menuLocalizedFieldRow(c.lang, field.LabelKey, sanitizeMenuText(field.Current), menuToneMuted))
		}
		summary = append(summary, menuRow{Text: i18n.T(c.lang, "menu.edit.impact"), Tone: menuToneMuted, Wrap: true, Card: true})
		ruleKey := "menu.edit.pathInvalid"
		switch field.Key {
		case "transport":
			ruleKey = "menu.edit.transportInvalid"
		case "domain", "server-name":
			ruleKey = "menu.edit.domainInvalid"
		case "grpc-service":
			ruleKey = "menu.edit.grpcServiceInvalid"
		case "uuid5":
			ruleKey = "menu.edit.uuid5Invalid"
			summary = append(summary, menuHelpNote(c.lang, "menu.edit.uuid5Hint"))
		}
		return menuInputPage{
			Title:      i18n.T(c.lang, "menu.action.editConfig"),
			Breadcrumb: i18n.T(c.lang, field.LabelKey),
			Summary:    summary,
			Prompt:     i18n.T(c.lang, field.Prompt),
			Help: []menuRow{
				menuHelpNote(c.lang, ruleKey),
				menuHelpNote(c.lang, "menu.edit.impact"),
			},
			Validate:   menuConfigEditValidate(field, c.lang),
			AllowEmpty: field.Key == "uuid5",
		}
	})
	if !ok {
		menuPauseAfterOutput(ctx, scanner, opts, cfg)
		return false
	}
	cfg = menuSessionConfig(cfg)
	if field.Key == "uuid5" {
		value = strings.TrimSpace(value)
		if value == "" {
			generated, genErr := xraycfg.NewIDC()
			if genErr != nil {
				menuShowConfigEditResult(ctx, scanner, opts, cfg, field, value, menuConfigEditReport{failureDetail: genErr.Error()}, false)
				return true
			}
			value = generated
		}
	}
	dryArgs := menuConfigEditArgs(cfg, field, value, true)
	code, raw, errRaw := menuDispatchJSONErr(ctx, opts, cfg, "xray", dryArgs)
	var preview menuConfigEditReport
	if code != 0 {
		menuShowConfigEditResult(ctx, scanner, opts, cfg, field, value, menuConfigEditReport{failureDetail: menuFailureDetail(raw, errRaw)}, false)
		return true
	}
	if err := json.Unmarshal(raw, &preview); err != nil {
		menuShowConfigEditResult(ctx, scanner, opts, cfg, field, value, menuConfigEditReport{}, false)
		return true
	}
	if preview.NoChanges || len(preview.Changed) == 0 {
		menuShowConfigEditResult(ctx, scanner, opts, cfg, field, value, preview, true)
		return true
	}
	page := menuPage{
		Title: i18n.T(cfg.lang, "menu.action.editConfig"),
		Summary: []menuRow{
			{Text: fmt.Sprintf("%s → %s", i18n.T(cfg.lang, field.LabelKey), sanitizeMenuText(value)), Tone: menuToneTitle, Card: true, Wrap: true},
			{Text: i18n.T(cfg.lang, "menu.edit.changed", strings.Join(menuSanitizeList(preview.Changed), ", ")), Tone: menuToneMuted, Card: true, Wrap: true},
			{Text: i18n.T(cfg.lang, "menu.edit.previewImpact"), Tone: menuToneNormal, Card: true, Wrap: true},
		},
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
			{Text: "1  " + i18n.T(cfg.lang, "menu.edit.confirm"), Tone: menuToneAction},
			{Text: "0  " + i18n.T(cfg.lang, "menu.cancel"), Tone: menuToneShortcut},
		}}},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	if preview.Disconnect {
		page.Summary = append(page.Summary, menuRow{Text: i18n.T(cfg.lang, "menu.edit.disconnect"), Tone: menuToneWarning, Card: true, Wrap: true})
	}
	for _, warning := range preview.Warnings {
		text := sanitizeMenuText(warning)
		if warning == deploy.RealitySNIDialHostWarning {
			text = i18n.T(cfg.lang, "menu.edit.preview.sniDialHost")
		}
		if strings.TrimSpace(text) != "" {
			page.Summary = append(page.Summary, menuRow{Text: "! " + text, Tone: menuToneWarning, Card: true, Wrap: true})
		}
	}
	if !menuConfirmPage(ctx, scanner, opts, cfg, page) {
		menuRenderCancelled(opts, cfg)
		return false
	}
	if ctx.Err() != nil {
		fmt.Fprintln(opts.Out)
		return false
	}
	applyArgs := menuConfigEditArgs(cfg, field, value, false)
	code, raw, errRaw = menuDispatchJSONErr(ctx, opts, cfg, "xray", applyArgs)
	var report menuConfigEditReport
	if code != 0 {
		if json.Unmarshal(raw, &report) != nil {
			report = menuConfigEditReport{}
		}
		report.failureDetail = menuFirstLine(string(errRaw))
		menuShowConfigEditResult(ctx, scanner, opts, cfg, field, value, report, false)
		return true
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		menuShowConfigEditResult(ctx, scanner, opts, cfg, field, value, menuConfigEditReport{}, false)
		return true
	}
	menuShowConfigEditResult(ctx, scanner, opts, cfg, field, value, report, true)
	return true
}

// menuConfigEditReport is the bounded subset of the shared edit report the
// result page needs. It never carries config bytes or credentials.
type menuConfigEditReport struct {
	DryRun       bool     `json:"dryRun"`
	NoChanges    bool     `json:"noChanges"`
	Changed      []string `json:"changed"`
	Transport    string   `json:"transport"`
	Domain       string   `json:"domain"`
	NewSHA256    string   `json:"newSha256"`
	BackupDir    string   `json:"backupDir"`
	Disconnect   bool     `json:"disconnect"`
	FailurePoint string   `json:"failurePoint"`
	Warnings     []string `json:"warnings"`
	CertNotAfter string   `json:"certNotAfter"`
	ShortIDs     []string `json:"shortIds"`
	// The core runs a real client through the edited entry point and reports the
	// verdict here; the menu may only claim a verified data plane when this is
	// "ok:". Rollback gets its own verdict because restoring files is not proof
	// that the old link still works.
	RealityProbe         string `json:"realityProbe"`
	RealityRollbackProbe string `json:"realityRollbackProbe"`
	failureDetail        string
}

func menuConfigEditArgs(cfg config, field menuConfigEditField, value string, dryRun bool) []string {
	args := []string{"config", "edit", field.Flag, value, "--json"}
	if dryRun {
		args = append(args, "--dry-run")
	} else {
		args = append(args, "--yes")
	}
	if cfg.root != "/" || host.InContainer() {
		args = append(args, "--container")
	}
	return args
}

func menuShowConfigEditResult(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, field menuConfigEditField, value string, report menuConfigEditReport, ok bool) {
	for {
		cfg = menuSessionConfig(cfg)
		page, options := menuConfigEditResultPage(ctx, cfg, field, value, report, ok)
		action := menuShowResult(ctx, scanner, opts, cfg, page, options, "menu.back")
		switch action {
		case "2":
			menuDetailPage(ctx, scanner, opts, cfg, "menu.result.details", func(c config) []menuRow {
				detail := []menuRow{
					{Text: i18n.T(c.lang, "menu.edit.changed", strings.Join(menuSanitizeList(report.Changed), ", ")), Tone: menuToneMuted, Card: true, Wrap: true},
					{Text: menuLocalizedFieldRow(c.lang, "menu.transport", sanitizeMenuText(report.Transport), menuToneMuted).Text, Tone: menuToneMuted, Card: true},
				}
				for _, warning := range menuSanitizeList(report.Warnings) {
					if strings.TrimSpace(warning) != "" {
						detail = append(detail, menuRow{Text: warning, Tone: menuToneWarning, Card: true, Wrap: true})
					}
				}
				if report.failureDetail != "" {
					detail = append(detail, menuRow{Text: menuFirstLine(report.failureDetail), Tone: menuToneMuted, Card: true, Wrap: true})
				}
				if report.RealityRollbackProbe != "" {
					detail = append(detail, menuRow{Text: i18n.T(c.lang, "cli.xray.edit.rollbackProbe", menuFirstLine(report.RealityRollbackProbe)), Tone: menuToneMuted, Card: true, Wrap: true})
				}
				if report.NewSHA256 != "" {
					detail = append(detail, menuRow{Text: "sha256: " + report.NewSHA256, Tone: menuToneMuted, Card: true})
				}
				if report.BackupDir != "" {
					detail = append(detail, menuRow{Text: "backup: " + sanitizeMenuText(report.BackupDir), Tone: menuToneMuted, Card: true})
				}
				return detail
			})
		default:
			return
		}
	}
}

func menuConfigEditResultPage(ctx context.Context, cfg config, field menuConfigEditField, value string, report menuConfigEditReport, ok bool) (menuPage, []menuResultOption) {
	rows := []menuRow{
		{Text: fmt.Sprintf("%s → %s", i18n.T(cfg.lang, field.LabelKey), sanitizeMenuText(value)), Tone: menuToneMuted, Card: true, Wrap: true},
	}
	options := []menuResultOption{}
	switch {
	case ok && report.NoChanges:
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.result.noChange"), Tone: menuToneMuted, Card: true, Wrap: true})
	case ok:
		titleKey := "menu.edit.result.completed"
		titleTone := menuToneSuccess
		if !probePassed(report.RealityProbe) {
			titleKey = "menu.port.result.partialTitle"
			titleTone = menuToneWarning
		}
		rows = append(rows,
			menuRow{Text: i18n.T(cfg.lang, titleKey), Tone: titleTone, Card: true, Wrap: true},
			menuRow{Text: "✓ " + i18n.T(cfg.lang, "menu.port.result.validated"), Tone: menuToneSuccess, Card: true, Wrap: true},
			menuServiceReadinessRow(ctx, cfg),
			menuConfigEditClientRow(cfg.lang, report.RealityProbe),
			menuRow{Text: i18n.T(cfg.lang, "menu.edit.result.next"), Tone: menuToneMuted, Card: true, Wrap: true},
		)
		options = append(options, menuResultOption{Key: "2", LabelKey: "menu.result.details"})
	default:
		detail := menuFirstLine(report.FailurePoint)
		if detail == "" {
			detail = menuFirstLine(report.failureDetail)
		}
		if detail == "" {
			detail = i18n.T(cfg.lang, "menu.unknown")
		}
		// Neither a failure point nor a successful old-link probe proves that
		// every part of the previous configuration was restored.
		rows = append(rows,
			menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.edit.result.failed"), detail), Tone: menuToneError, Card: true, Wrap: true},
			menuHelpNote(cfg.lang, "menu.port.result.partialNext"),
		)
		if report.failureDetail != "" || report.FailurePoint != "" || report.RealityRollbackProbe != "" {
			options = append(options, menuResultOption{Key: "2", LabelKey: "menu.result.details"})
		}
	}
	if hasWarning(report.Warnings) {
		rows = append(rows, menuRow{Text: "! " + i18n.T(cfg.lang, "menu.edit.result.warningDetails"), Tone: menuToneWarning, Card: true, Wrap: true})
		if len(options) == 0 {
			options = append(options, menuResultOption{Key: "2", LabelKey: "menu.result.details"})
		}
	}
	return menuPage{Title: i18n.T(cfg.lang, "menu.action.editConfig"), Summary: rows}, options
}

func menuConfigEditClientRow(lang, verdict string) menuRow {
	if probePassed(verdict) {
		return menuRow{Text: "✓ " + i18n.T(lang, "menu.result.verify.client.ok"), Tone: menuToneSuccess, Card: true, Wrap: true}
	}
	return menuRow{Text: "! " + i18n.T(lang, "menu.result.verify.client"), Tone: menuToneWarning, Card: true, Wrap: true}
}

// menuServiceReadinessRow separates "the config was accepted" from "the service
// is actually running". It re-reads the existing status snapshot instead of
// assuming that a committed transaction implies a healthy unit.
func menuServiceReadinessRow(ctx context.Context, cfg config) menuRow {
	_, row, _ := menuServiceReadiness(ctx, cfg)
	return row
}

// menuServiceReadiness also reports whether the fresh snapshot proves a
// relevant managed service active. A successful client probe is stronger
// end-to-end evidence, but it must not turn an unqueried sandbox unit into a
// confirmed service check.
func menuServiceReadiness(ctx context.Context, cfg config) (menuDailyData, menuRow, bool) {
	fresh := readMenuDailyData(ctx, cfg.root, cfg.lang)
	return menuServiceReadinessFromData(cfg, fresh)
}

func menuServiceReadinessFromData(cfg config, fresh menuDailyData) (menuDailyData, menuRow, bool) {
	active := func(value menuDataValue[string]) bool {
		return value.State == menuDataKnown && strings.EqualFold(strings.TrimSpace(value.Value), "active")
	}
	xrayRequired := fresh.XrayService.State != menuDataNotApplicable
	nginxRequired := fresh.NginxService.State != menuDataNotApplicable
	verified := (xrayRequired || nginxRequired) &&
		(!xrayRequired || active(fresh.XrayService)) &&
		(!nginxRequired || active(fresh.NginxService))
	if verified {
		name := "Xray"
		if xrayRequired && nginxRequired {
			name = "Xray + Nginx"
		} else if !xrayRequired && nginxRequired {
			name = "Nginx"
		}
		return fresh, menuRow{Text: "✓ " + i18n.T(cfg.lang, "menu.result.verify.service.ok", name), Tone: menuToneSuccess, Card: true, Wrap: true}, true
	}
	// Keep the actual failed/unknown unit visible rather than replacing it with
	// a generic warning or letting another active service imply overall health.
	for _, service := range []struct {
		name  string
		value menuDataValue[string]
	}{{"Xray", fresh.XrayService}, {"Nginx", fresh.NginxService}} {
		if service.value.State != menuDataNotApplicable && !active(service.value) {
			row := menuServiceRow(cfg.lang, "menu."+strings.ToLower(service.name), service.value)
			row.Text = "! " + row.Text
			row.Tone = menuToneWarning
			row.Card, row.Wrap = true, true
			return fresh, row, false
		}
	}
	return fresh, menuRow{Text: "! " + i18n.T(cfg.lang, "menu.result.verify.service.unknown"), Tone: menuToneWarning, Card: true, Wrap: true}, false
}

func hasWarning(values []string) bool {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return true
		}
	}
	return false
}

func menuSanitizeList(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, sanitizeMenuText(value))
	}
	return out
}

func menuSanitizeJoined(values []string) string {
	return strings.Join(menuSanitizeList(values), "; ")
}

// menuFailureDetail prefers the core's machine failure point and falls back to
// the first captured stderr line, so a rejected change still explains itself.
func menuFailureDetail(raw, errRaw []byte) string {
	state := menuFailureStateWithStderr(raw, errRaw)
	detail := strings.TrimPrefix(state, "FAILED · ")
	if detail == "FAILED" {
		return ""
	}
	return detail
}
