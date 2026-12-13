package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"unicode"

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

func menuShareReportValid(code int, raw []byte, selectedUser string) (menuShareReport, bool) {
	var info menuShareReport
	if code != 0 || json.Unmarshal(raw, &info) != nil {
		return info, false
	}
	if info.Mode == "" || info.Transport == "" || info.Host == "" || info.Port < 1 || info.Port > 65535 || info.ShareURI == "" {
		return info, false
	}
	if selectedUser != "" && info.Email != selectedUser {
		return info, false
	}
	return info, true
}

func menuUsersShareJSON(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, user string, inboundIndex int, hostValue, path string) {
	args := []string{"share", "--path", path, "--inbound", strconv.Itoa(inboundIndex), "--user", user, "--host", hostValue}
	code, raw, errRaw := menuShareDispatch(ctx, opts, cfg, "xray", args)
	if ctx.Err() != nil {
		return
	}
	info, ok := menuShareReportValid(code, raw, user)
	cfg = menuSessionConfig(cfg)
	menuShowResult(ctx, scanner, opts, cfg, menuPage{
		Title:      i18n.T(cfg.lang, "menu.users.action.share"),
		Breadcrumb: i18n.T(cfg.lang, "menu.category.2"),
		Summary:    menuShareResultRows(cfg.lang, info, ok, errRaw),
	}, nil, "menu.result.return")
}

func menuShareSingleLine(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return -1
		}
		return r
	}, value)
}

func menuShareResultRows(lang string, info menuShareReport, ok bool, errRaw []byte) []menuRow {
	if !ok {
		rows := []menuRow{{Text: i18n.T(lang, "menu.share.invalidReport"), Tone: menuToneError, Wrap: true, Card: true}}
		if detail := menuTrafficDetail(errRaw); detail != "" {
			rows = append(rows, menuRow{Text: i18n.T(lang, "menu.doctor.detail", detail), Tone: menuToneMuted, Wrap: true, Card: true})
		}
		return rows
	}
	rows := []menuRow{
		{Text: i18n.T(lang, "menu.share.target", sanitizeMenuText(info.Email), sanitizeMenuText(info.Mode), sanitizeMenuText(info.Transport), sanitizeMenuText(info.Host), info.Port), Tone: menuToneTitle, Wrap: true, Card: true},
		// Do not word-wrap a URI: inserted spaces or line breaks would corrupt
		// copy/paste. Terminal wrapping is visual only.
		{Text: menuShareSingleLine(info.ShareURI), Tone: menuToneNormal, Card: true},
		{Text: i18n.T(lang, "menu.share.credentialNotice"), Tone: menuToneWarning, Wrap: true, Card: true},
	}
	for _, warning := range info.Warnings {
		warning = menuTrafficDetail([]byte(warning))
		if warning = menuFirstLine(warning); warning != "" {
			rows = append(rows, menuRow{Text: warning, Tone: menuToneWarning, Wrap: true, Card: true})
		}
	}
	return rows
}
