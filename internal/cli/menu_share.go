package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"unicode"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

type menuShareReport struct {
	Mode      string   `json:"mode"`
	Transport string   `json:"transport"`
	UUID      string   `json:"uuid"`
	Email     string   `json:"email"`
	Host      string   `json:"host"`
	Port      int      `json:"port"`
	ShareURI  string   `json:"shareUri"`
	ClashYAML string   `json:"clashYaml"`
	Warnings  []string `json:"warnings"`
}

var menuShareDispatch = menuDispatchJSONErr
var menuShareTerminalQR = terminalQR

func menuShareReportValid(code int, raw []byte, selectedUser string) (menuShareReport, bool) {
	var info menuShareReport
	if code != 0 || json.Unmarshal(raw, &info) != nil {
		return info, false
	}
	if info.Mode == "" || info.Transport == "" || info.Host == "" || info.Port < 1 || info.Port > 65535 || info.ShareURI == "" {
		return info, false
	}
	if selectedUser == "" || info.Email != selectedUser {
		return info, false
	}
	return info, true
}

func menuUsersShareJSON(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, user string, inboundIndex int, hostValue, path string, qr bool) {
	args := []string{"share", "--path", path, "--inbound", strconv.Itoa(inboundIndex), "--user", user, "--host", hostValue}
	code, raw, errRaw := menuShareDispatch(ctx, opts, cfg, "xray", args)
	if ctx.Err() != nil {
		return
	}
	info, ok := menuShareReportValid(code, raw, user)
	cfg = menuSessionConfig(cfg)
	titleKey := "menu.users.action.share"
	if qr {
		titleKey = "menu.users.action.qr"
	}
	title := i18n.T(cfg.lang, titleKey)
	breadcrumb := i18n.T(cfg.lang, "menu.category.2")
	qrText, qrNotice, qrDetail := "", "", ""
	if ok && qr {
		caps := detectMenuTerminalCaps(opts.In, opts.Out)
		switch {
		case caps.ASCII:
			qrNotice = i18n.T(cfg.lang, "menu.share.qrAscii")
		default:
			var qrErr error
			qrText, qrErr = menuShareTerminalQR(info.ShareURI, cfg.lang)
			if qrErr != nil {
				qrNotice = i18n.T(cfg.lang, "menu.share.qrUnavailable")
				qrDetail = menuFirstLine(host.RedactDiagnostic(qrErr.Error()))
				qrText = ""
			}
		}
	}
	rows := menuShareResultRows(cfg.lang, info, ok, errRaw, qrText, qrNotice, qrDetail)
	if ok && qrText != "" {
		caps := detectMenuTerminalCaps(opts.In, opts.Out)
		caps.Rows = max(1, caps.Rows-1)
		base := menuPage{Title: title, Breadcrumb: breadcrumb}
		build := func(summary []menuRow, index, count int) menuPage {
			page := base
			page.Summary = menuResultWithPageStatus(cfg.lang, summary, index, count)
			page.Footer = menuResultPagerFooter(cfg.lang, "menu.result.return", index, count, caps)
			page.Prompt = i18n.T(cfg.lang, "menu.prompt")
			return page
		}
		requiredColumns := 0
		for _, line := range strings.Split(strings.TrimRight(qrText, "\n"), "\n") {
			requiredColumns = max(requiredColumns, displayColumns("  "+menuShareSingleLine(line)))
		}
		// Measure at the width needed by the matrix: wrapped prose may need
		// fewer rows there, and the reported requirement must describe the
		// complete page rather than just the QR matrix.
		requiredCaps := caps
		requiredCaps.Columns = max(requiredCaps.Columns, requiredColumns)
		requiredRows := len(pageRowsForCaps(build(rows, 0, 1), requiredCaps, false))
		if requiredColumns > 120 {
			qrNotice = i18n.T(cfg.lang, "menu.share.qrTooWide")
			rows = menuShareResultRows(cfg.lang, info, true, nil, "", qrNotice)
		} else if requiredColumns > caps.Columns || requiredRows > caps.Rows {
			qrNotice = i18n.T(cfg.lang, "menu.share.qrTooSmall", requiredColumns, requiredRows+1)
			rows = menuShareResultRows(cfg.lang, info, true, nil, "", qrNotice)
		}
	}
	page := menuPage{Title: title, Breadcrumb: breadcrumb, Summary: rows}
	menuShowPaginatedResult(ctx, scanner, opts, cfg, func(config) menuPage { return page }, "menu.result.return", false)
}

func menuShareSingleLine(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return -1
		}
		return r
	}, value)
}

func menuShareResultRows(lang string, info menuShareReport, ok bool, errRaw []byte, qrText, qrNotice string, qrDetail ...string) []menuRow {
	if !ok {
		rows := []menuRow{{Text: i18n.T(lang, "menu.share.invalidReport"), Tone: menuToneError, Wrap: true, Card: true}}
		if detail := menuTrafficDetail(errRaw); detail != "" {
			rows = append(rows, menuRow{Text: i18n.T(lang, "menu.doctor.detail", detail), Tone: menuToneMuted, Wrap: true, Card: true})
		}
		return rows
	}
	rows := []menuRow{
		{Text: i18n.T(lang, "menu.share.target", sanitizeMenuText(info.Email), sanitizeMenuText(info.Mode), sanitizeMenuText(info.Transport), sanitizeMenuText(info.Host), info.Port), Tone: menuToneTitle, Wrap: true, Card: true},
	}
	if qrNotice != "" {
		rows = append(rows, menuRow{Text: qrNotice, Tone: menuToneWarning, Wrap: true, Card: true})
		if len(qrDetail) > 0 && qrDetail[0] != "" {
			rows = append(rows, menuRow{Text: i18n.T(lang, "menu.doctor.detail", qrDetail[0]), Tone: menuToneMuted, Wrap: true, Card: true})
		}
	}
	if qrText != "" {
		for _, line := range strings.Split(strings.TrimRight(qrText, "\n"), "\n") {
			// Prefix every matrix row uniformly. pageRowsForCaps does not add
			// its gutter to lines that already start with whitespace, so relying
			// on the encoder's own leading spaces would misalign the symbol.
			rows = append(rows, menuRow{Text: "  " + menuShareSingleLine(line), Tone: menuToneNormal, Card: true})
		}
	} else {
		// Count automatic terminal-wrap rows for pagination without inserting
		// newlines or continuation indentation into the copyable URI itself.
		rows = append(rows, menuRow{Text: menuShareSingleLine(info.ShareURI), Tone: menuToneNormal, MeasureTerminalWrap: true, Card: true})
	}
	rows = append(rows, menuRow{Text: i18n.T(lang, "menu.share.credentialNotice"), Tone: menuToneWarning, Wrap: true, Card: true})
	for _, warning := range info.Warnings {
		warning = menuTrafficDetail([]byte(warning))
		if warning = menuFirstLine(warning); warning != "" {
			rows = append(rows, menuRow{Text: warning, Tone: menuToneWarning, Wrap: true, Card: true})
		}
	}
	return rows
}
