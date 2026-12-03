package cli

import (
	"bufio"
	"context"
	"fmt"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

// menuInputPage is one titled page plus exactly one required field. It exists
// so a task can show the object it will act on, the value the core will fill in
// automatically and the cancel affordance before the first keystroke, instead
// of dropping the operator into a bare prompt with no context.
type menuInputPage struct {
	Title      string
	Breadcrumb string
	Summary    []menuRow
	Prompt     string
	// Validate returns an already-localized rejection message for a value the
	// core would refuse, so the page retries locally instead of dispatching a
	// command that can only fail.
	Validate func(string) string
}

// menuReadInputPage renders the page once and then reads one required value.
// Cancel ("0"), EOF and interrupt all return ok=false so the caller can never
// continue into a transaction; invalid input retries locally and does not
// repaint the whole menu.
func menuReadInputPage(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, page menuInputPage) (string, bool) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	rendered := false
	for {
		if ctx.Err() != nil {
			return "", false
		}
		if !rendered {
			renderTerminalMenuPage(opts.Out, caps, menuPage{
				Title:          page.Title,
				Breadcrumb:     page.Breadcrumb,
				Summary:        page.Summary,
				Footer:         menuShortcutRows(cfg.lang, caps, "0", "menu.cancel"),
				OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
				Prompt:         page.Prompt,
			})
			rendered = true
		} else {
			writeMenuPrompt(opts.Out, caps, page.Prompt)
		}
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			if ctx.Err() != nil {
				return "", false
			}
			// EOF is a cancel: nothing is written and the caller must not
			// fall through into a dispatch.
			menuRenderCancelled(opts, cfg)
			return "", false
		}
		value := stripTerminalControls(strings.TrimSpace(line))
		if value == "0" {
			menuRenderCancelled(opts, cfg)
			return "", false
		}
		if value == "" {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
			continue
		}
		if page.Validate != nil {
			if message := page.Validate(value); message != "" {
				fmt.Fprintln(opts.Err, message)
				continue
			}
		}
		return value, true
	}
}

// menuResultOption is one follow-up action offered on a result page. Key is the
// byte the operator types; LabelKey is a catalog key.
type menuResultOption struct {
	Key      string
	LabelKey string
}

// menuShowResult renders a result state together with its follow-up actions and
// keeps it on screen until the operator picks an action or returns. It returns
// the chosen option key, or "" for return/EOF/interrupt; the caller owns what
// each option means and must not treat a return as success.
func menuShowResult(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, page menuPage, options []menuResultOption, backKey string) string {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	page.Sections = append([]menuSection{}, page.Sections...)
	if len(options) > 0 {
		rows := make([]menuRow, 0, len(options))
		for _, option := range options {
			rows = append(rows, menuRow{Text: option.Key + "  " + i18n.T(cfg.lang, option.LabelKey), Tone: menuToneAction})
		}
		page.Sections = append(page.Sections, menuSection{SeparatorBefore: true, Rows: rows})
	}
	page.Footer = []menuRow{{Text: "0  " + i18n.T(cfg.lang, backKey), Tone: menuToneShortcut}}
	if page.OverflowNotice == "" {
		page.OverflowNotice = i18n.T(cfg.lang, "menu.overflow")
	}
	renderTerminalMenuPage(opts.Out, caps, page)
	for ctx.Err() == nil {
		writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.prompt"))
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return ""
		}
		choice := strings.TrimSpace(line)
		if choice == "" || choice == "0" {
			return ""
		}
		for _, option := range options {
			if choice == option.Key {
				return option.Key
			}
		}
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
	}
	return ""
}

// menuDetailPage shows the raw-but-sanitized execution detail for one result
// and waits for a plain return, so diagnostics never displace the result state
// itself.
func menuDetailPage(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, titleKey string, rows []menuRow) {
	menuDetailPageBack(ctx, scanner, opts, cfg, titleKey, "menu.result.return", rows)
}

// menuDetailPageBack keeps the same single-frame detail layout but lets the
// caller name where "0" actually goes, so a certificate page does not offer to
// return to the user list.
func menuDetailPageBack(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, titleKey, backKey string, rows []menuRow) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	renderTerminalMenuPage(opts.Out, caps, menuPage{
		Title:          i18n.T(cfg.lang, titleKey),
		Summary:        rows,
		Footer:         []menuRow{{Text: "0  " + i18n.T(cfg.lang, backKey), Tone: menuToneShortcut}},
		Prompt:         i18n.T(cfg.lang, "menu.prompt"),
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	})
	menuWaitForUserResultReturn(ctx, scanner, opts, cfg)
}

// menuLocalizedFieldRow is one "label: value" fact in the requested language.
// Values are sanitized by the caller; only prose rows wrap so identifiers and
// paths stay copyable.
func menuLocalizedFieldRow(lang, labelKey, value string, tone menuTone) menuRow {
	return menuRow{Text: i18n.T(lang, labelKey) + i18n.T(lang, "menu.label.separator") + value, Tone: tone, Card: true, Wrap: true}
}

func menuLocalizedCountRow(lang, key string, args ...any) menuRow {
	return menuRow{Text: i18n.T(lang, key, args...), Tone: menuToneMuted, Card: true, Wrap: true}
}

// menuFirstLine keeps a normalized diagnostic value bounded to one line: a
// result page names the cause, it does not page through a stack trace.
func menuFirstLine(value string) string {
	for _, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(sanitizeMenuText(line))
		if line != "" {
			return line
		}
	}
	return ""
}
