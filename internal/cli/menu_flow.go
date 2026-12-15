package cli

import (
	"bufio"
	"context"
	"fmt"
	"io"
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
	Help       []menuRow
	// Validate returns an already-localized rejection message for a value the
	// core would refuse, so the page retries locally instead of dispatching a
	// command that can only fail.
	Validate func(string) string
	// AllowEmpty lets a field define its displayed current value as the
	// default. The caller resolves empty input; required fields keep the
	// historical rejection of empty input.
	AllowEmpty bool
	// CancelReturnKey, when set, replaces the transient cancel notice with a
	// complete read-only result page and owns its single explicit 0 return.
	CancelReturnKey string
	// InlineValidation keeps Validate failures in the visible TTY transcript.
	// Other input pages retain their historical stderr-only behavior.
	InlineValidation bool
	// Numeric normalizes Unicode decimal digits before cancellation and
	// validation. It must not be set for names, paths, UUIDs or other text.
	Numeric bool
	// AllowLiteralZero lets a free-text field accept the escaped token \0 as
	// the literal value "0" without changing the universal 0=cancel convention.
	// The field's help must document this escape.
	AllowLiteralZero bool
	// Sensitive suppresses terminal echo while the value is typed. Non-TTY
	// readers keep their existing behavior; a real terminal that cannot
	// disable echo fails closed instead of displaying the value.
	Sensitive bool
	// PreserveOuterSpace is for exact typed confirmation phrases, where
	// surrounding spaces must make the comparison fail. Cancellation still
	// accepts a trimmed 0, but the returned value keeps its original spaces.
	PreserveOuterSpace bool
}

// menuNavKeys answers the two keys every page that shows "? Help" and
// "L Language" must honour. Both reuse the main menu's own help printer and
// language chooser, so a task page can never promise behaviour the product does
// not already have; the returned config carries the language the chooser
// settled on so the page repaints itself in it. handled=false means the key is
// not a navigation key and the caller owns it.
func menuNavKeys(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, choice string) (config, bool) {
	switch strings.ToLower(strings.TrimSpace(choice)) {
	case "?":
		printHelp(opts, cfg.lang)
		menuPauseAfterOutput(ctx, scanner, opts, cfg)
		return cfg, true
	case "l":
		return configWithLanguage(cfg, chooseMenuLanguage(ctx, scanner, opts, cfg)), true
	}
	return cfg, false
}

func menuTaskNavKeys(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, choice string, help func() menuPage) (config, bool) {
	if choice != "?" || help == nil {
		return menuNavKeys(ctx, scanner, opts, cfg, choice)
	}
	page := help()
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	page.Title = i18n.T(cfg.lang, "menu.help")
	page.Footer = []menuRow{{Text: "0  " + i18n.T(cfg.lang, "menu.back"), Tone: menuToneShortcut}}
	page.OverflowNotice = i18n.T(cfg.lang, "menu.overflow")
	renderTerminalMenuPage(opts.Out, caps, page)
	writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.prompt"))
	menuWaitForUserResultReturn(ctx, scanner, opts, cfg)
	return cfg, true
}

func menuHelpNote(lang, key string) menuRow {
	return menuRow{Text: i18n.T(lang, key), Tone: menuToneMuted, Card: true, Wrap: true}
}

// menuReadonlyPage keeps one read-only frame on screen (detail, result or
// cancel notice) and owns 0/?/L so the footer and the accepted keys always
// agree. Invalid input retries locally; it never repaints the whole page.
// paint is a function rather than a page because "L" has to rebuild every
// localized row, not just the footer.
func menuReadonlyPage(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, paint func(config) menuPage) config {
	return menuReadonlyPageLoop(ctx, scanner, opts, cfg, paint, nil, false)
}

// menuReadonlyPaginatedPage adds N/P to a read-only result whose paint function
// can rebuild the complete localized page after help or a language change.
func menuReadonlyPaginatedPage(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, paint func(config) menuPage) config {
	return menuReadonlyPaginatedPageLoop(ctx, scanner, opts, cfg, paint)
}

// menuReadonlyPageAfterPaint is the same loop when the caller has already drawn
// the frame (a result page renders, then prints the failing command's reason,
// then waits); it must not draw a second copy on top.
func menuReadonlyPageAfterPaint(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, paint func(config) menuPage) config {
	return menuReadonlyPageLoop(ctx, scanner, opts, cfg, paint, nil, true)
}

func menuReadonlyPageLoop(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, paint, help func(config) menuPage, firstDrawn bool) config {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	rendered := firstDrawn
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		if !rendered {
			renderTerminalMenuPage(opts.Out, caps, paint(cfg))
			rendered = true
		}
		writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.prompt"))
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return cfg
		}
		choice := menuASCIIDecimalDigits(strings.TrimSpace(line))
		if choice == "0" || strings.EqualFold(choice, "q") || strings.EqualFold(choice, "b") || strings.EqualFold(choice, "back") {
			return cfg
		}
		var taskHelp func() menuPage
		if help != nil {
			taskHelp = func() menuPage { return help(cfg) }
		}
		if next, handled := menuTaskNavKeys(ctx, scanner, opts, cfg, choice, taskHelp); handled {
			cfg = next
			// Help scrolled the frame away and a language change relabels it,
			// so both need a full repaint rather than a bare prompt.
			rendered = false
			continue
		}
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
	}
	return cfg
}

func menuReadonlyPaginatedPageLoop(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, paint func(config) menuPage) config {
	cfg, _ = menuReadonlyPaginatedResultLoop(ctx, scanner, opts, cfg, paint, nil, "menu.result.return")
	return cfg
}

// menuReadonlyPaginatedResultLoop is the retained-result loop with optional
// follow-up actions. It returns the chosen option key; 0/EOF return "".
func menuReadonlyPaginatedResultLoop(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, paint func(config) menuPage, options []menuResultOption, backKey string) (config, string) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	pageIndex := 0
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		base := menuResultPage(cfg, paint(cfg), options)
		build := func(summary []menuRow, index, count int) menuPage {
			p := base
			p.Summary = menuResultWithPageStatus(cfg.lang, summary, index, count)
			p.Footer = menuResultPagerNavFooter(cfg.lang, backKey, index, count, caps)
			p.Prompt = i18n.T(cfg.lang, "menu.prompt")
			if count > 1 {
				p.OverflowNotice = ""
			}
			return p
		}
		pages := menuPaginateResultRows(base.Summary, caps, build)
		pageIndex = min(pageIndex, len(pages)-1)
		renderTerminalMenuPage(opts.Out, caps, build(pages[pageIndex], pageIndex, len(pages)))
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return cfg, ""
		}
		choice := strings.TrimSpace(line)
		if choice == "0" || strings.EqualFold(choice, "q") || strings.EqualFold(choice, "b") || strings.EqualFold(choice, "back") {
			return cfg, ""
		}
		if nextPage, handled := menuResultPageIndex(choice, pageIndex, len(pages)); handled {
			pageIndex = nextPage
			continue
		}
		for _, option := range options {
			if strings.EqualFold(choice, option.Key) {
				return cfg, option.Key
			}
		}
		if next, handled := menuTaskNavKeys(ctx, scanner, opts, cfg, choice, nil); handled {
			cfg = next
			pageIndex = 0
		} else {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		}
	}
	return cfg, ""
}

// menuReadInputPage renders the page and then reads one required value. Cancel
// ("0"), EOF and interrupt all return ok=false so the caller can never continue
// into a transaction; invalid input retries locally and does not repaint the
// whole menu.
//
// build receives the live config rather than a finished page because the footer
// advertises "L Change language": after the operator switches language the body
// has to be rebuilt in the new one. Passing a page built once with the old
// language leaves an English footer under Chinese rows, which is worse than not
// offering the key at all.
func menuReadInputPage(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, build func(config) menuInputPage) (string, bool) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	rendered := false
	for {
		if ctx.Err() != nil {
			return "", false
		}
		cfg = menuSessionConfig(cfg)
		page := build(cfg)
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
		restoreEcho := func() {}
		if page.Sensitive {
			restore, _, echoErr := menuDisableInputEcho(opts.In)
			if echoErr != nil {
				fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.input.sensitiveEchoUnavailable"))
				return "", false
			}
			restoreEcho = restore
		}
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		restoreEcho()
		if page.Sensitive && ok {
			// Echo-off also suppresses Enter's newline. Keep the following
			// validation/confirmation frame visually separated.
			fmt.Fprintln(opts.Out)
		}
		if !ok {
			if ctx.Err() != nil {
				return "", false
			}
			// EOF is a cancel: nothing is written and the caller must not
			// fall through into a dispatch.
			menuRenderInputCancelledOrPage(ctx, scanner, opts, cfg, build, page)
			return "", false
		}
		value := stripTerminalControls(line)
		if !page.PreserveOuterSpace {
			value = strings.TrimSpace(value)
		}
		literalZero := page.AllowLiteralZero && value == `\0`
		if literalZero {
			value = "0"
		} else if page.Numeric {
			value = menuASCIIDecimalDigits(value)
		}
		if !literalZero && menuASCIIDecimalDigits(strings.TrimSpace(value)) == "0" {
			menuRenderInputCancelledOrPage(ctx, scanner, opts, cfg, build, page)
			return "", false
		}
		// The footer advertises "? Help" and "L Language", so both keys are
		// answered before the value is validated: a bare "?" used to be taken
		// as the user name and reached the confirmation page as a target.
		navValue := value
		if page.PreserveOuterSpace {
			navValue = strings.TrimSpace(navValue)
		}
		if next, handled := menuTaskNavKeys(ctx, scanner, opts, cfg, navValue, func() menuPage {
			return menuPage{Breadcrumb: page.Breadcrumb, Summary: page.Help}
		}); handled {
			cfg = next
			rendered = false
			continue
		}
		if value == "" && !page.AllowEmpty {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
			continue
		}
		if page.Validate != nil {
			if message := page.Validate(value); message != "" {
				if page.InlineValidation {
					writeMenuInputValidation(opts, caps, message)
				} else {
					fmt.Fprintln(opts.Err, message)
				}
				continue
			}
		}
		return value, true
	}
}

// menuReadDefaultValuePage is the titled counterpart of readDefault. Empty
// input selects defaultValue; "0", EOF and interrupt cancel. validate returns
// a localized error and retries locally without leaving the page.
func menuReadDefaultValuePage(
	ctx context.Context,
	scanner *bufio.Scanner,
	opts Options,
	cfg config,
	titleKey, breadcrumb, promptKey, defaultValue string,
	validate func(string) string,
) (string, bool) {
	value, ok := menuReadInputPage(ctx, scanner, opts, cfg, func(c config) menuInputPage {
		summary := []menuRow{{
			Text: i18n.T(c.lang, "menu.input.defaultValue", defaultValue),
			Tone: menuToneMuted, Card: true,
		}}
		return menuInputPage{
			Title:      i18n.T(c.lang, titleKey),
			Breadcrumb: breadcrumb,
			Summary:    summary,
			Prompt:     i18n.T(c.lang, promptKey),
			AllowEmpty: true,
			Validate: func(raw string) string {
				if raw == "" {
					raw = defaultValue
				}
				if validate == nil {
					return ""
				}
				return validate(raw)
			},
		}
	})
	if !ok {
		return "", false
	}
	value = strings.TrimSpace(value)
	if value == "" {
		value = defaultValue
	}
	return value, true
}

func writeMenuInputValidation(opts Options, caps menuTerminalCaps, message string) {
	// The loop top redraws the current localized prompt after continue. Only
	// write the bounded warning here; painting another prompt would stack two
	// prompts after every invalid value.
	text := "  ! " + message
	for _, line := range wrapMenuDescription(text, max(1, caps.Columns-2)) {
		if caps.Color {
			line = styleMenuRow(menuToneWarning, line)
		}
		_, _ = io.WriteString(opts.Out, line+"\n")
	}
}

func menuRenderInputCancelledOrPage(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, build func(config) menuInputPage, input menuInputPage) {
	if input.CancelReturnKey == "" {
		menuRenderInputCancelled(opts, cfg, input)
		return
	}
	menuRenderTaskCancelled(ctx, scanner, opts, cfg, func(c config) menuPage {
		current := build(c)
		return menuPage{Title: current.Title, Breadcrumb: current.Breadcrumb}
	}, input.CancelReturnKey)
}

func menuRenderInputCancelled(opts Options, cfg config, input menuInputPage) {
	cfg = menuSessionConfig(cfg)
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	renderTerminalMenuPage(opts.Out, caps, menuPage{
		Title:      input.Title,
		Breadcrumb: input.Breadcrumb,
		Summary: []menuRow{
			{Text: i18n.T(cfg.lang, "menu.cancelled"), Tone: menuToneMuted, Wrap: true, Card: true},
		},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	})
}

// menuResultOption is one follow-up action offered on a result page. Key is the
// byte the operator types; LabelKey is a catalog key.
type menuResultOption struct {
	Key      string
	LabelKey string
	// Action optionally names the loop action returned when this key is
	// pressed. It is internal behavior, not rendered text.
	Action string
	// Hidden accepts the key without adding a duplicate action row. Index
	// lists render the numbered objects themselves and need only N/P/?/0.
	Hidden bool
}

// menuShowResult renders a result state together with its follow-up actions and
// keeps it on screen until the operator picks an action or returns. It returns
// the chosen option key, or "" for return/EOF/interrupt; the caller owns what
// each option means and must not treat a return as success.
func menuShowResult(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, page menuPage, options []menuResultOption, backKey string) string {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	page = menuResultPage(cfg, page, options)
	base := page
	pageIndex := 0
	build := func(summary []menuRow, index, count int) menuPage {
		p := base
		p.Summary = menuResultWithPageStatus(cfg.lang, summary, index, count)
		p.Footer = menuResultPagerFooter(cfg.lang, backKey, index, count, caps)
		p.Prompt = i18n.T(cfg.lang, "menu.prompt")
		if count > 1 {
			p.OverflowNotice = ""
		}
		return p
	}
	pages := menuPaginateResultRowsWithOptions(base.Summary, caps, build, true)
	pageCount := len(pages)
	renderedPage := -1
	for ctx.Err() == nil {
		if renderedPage != pageIndex {
			renderTerminalMenuPage(opts.Out, caps, build(pages[pageIndex], pageIndex, pageCount))
			renderedPage = pageIndex
		} else {
			writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.prompt"))
		}
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return ""
		}
		choice := menuASCIIDecimalDigits(strings.TrimSpace(line))
		// Do not reserve B here: result pages may bind B to a contextual task,
		// such as Create backup. The advertised 0 key is the stable return.
		if choice == "0" {
			return ""
		}
		if next, handled := menuResultPageIndex(choice, pageIndex, pageCount); handled && pageCount > 1 {
			pageIndex = next
			continue
		}
		for _, option := range options {
			if strings.EqualFold(choice, option.Key) {
				return option.Key
			}
		}
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
	}
	return ""
}

// menuResultPage adds localized follow-up actions to a result frame.
func menuResultPagerFooter(lang, backKey string, page, count int, caps menuTerminalCaps) []menuRow {
	// Paged network/install results own N/P. Keep the footer limited to keys
	// this loop actually handles; menuShortcutRows would advertise ?/L here.
	footer := []menuRow{{Text: "0  " + i18n.T(lang, backKey), Tone: menuToneShortcut}}
	if lang == "fa" && !caps.ASCII {
		footer[0].Text = i18n.T(lang, backKey) + "  0"
	}
	if count > 1 {
		footer = append(footer,
			menuRow{Text: "N  " + i18n.T(lang, "menu.result.nextPage"), Tone: menuToneAction},
			menuRow{Text: "P  " + i18n.T(lang, "menu.result.previousPage"), Tone: menuToneAction},
		)
	}
	return footer
}

// menuResultPagerNavFooter is for loops that answer both ? and L in addition
// to 0/N/P. Loops without those handlers must use menuResultPagerFooter so
// their visible footer never promises dead keys.
func menuResultPagerNavFooter(lang, backKey string, page, count int, caps menuTerminalCaps) []menuRow {
	if caps.Columns > 60 {
		footer := menuShortcutRows(lang, caps, "0", backKey)
		if count > 1 {
			footer = append(footer,
				menuRow{Text: "N  " + i18n.T(lang, "menu.result.nextPage"), Tone: menuToneAction},
				menuRow{Text: "P  " + i18n.T(lang, "menu.result.previousPage"), Tone: menuToneAction},
			)
		}
		return footer
	}
	// At narrow widths keep short words rather than bare keys. Use the same
	// concise Language label as ordinary navigation; N/P remain separate so
	// their meaning is not mistaken for selection input.
	shortcut := func(key, message string) string {
		label := i18n.T(lang, message)
		if lang == "fa" && !caps.ASCII {
			return label + "  " + key
		}
		return key + "  " + label
	}
	footer := []menuRow{{
		Text: shortcut("0", "menu.nav.back.short") + "  ·  " + shortcut("?", "menu.nav.help.short"),
		Tone: menuToneShortcut,
	}, {Text: shortcut("L", "menu.language.short"), Tone: menuToneShortcut}}
	if count > 1 {
		footer = append(footer, menuRow{Text: "N  ·  P", Tone: menuToneAction})
	}
	return footer
}

func menuResultWithPageStatus(lang string, rows []menuRow, page, count int) []menuRow {
	if count <= 1 {
		return rows
	}
	out := append([]menuRow{}, rows...)
	return append(out, menuRow{Text: i18n.T(lang, "menu.result.pageStatus", page+1, count), Tone: menuToneMuted, Card: true})
}

func menuResultPageIndex(choice string, pageIndex, pageCount int) (int, bool) {
	switch {
	case strings.EqualFold(choice, "n") || strings.EqualFold(choice, "next"):
		if pageIndex+1 < pageCount {
			return pageIndex + 1, true
		}
		return pageIndex, true
	case strings.EqualFold(choice, "p") || strings.EqualFold(choice, "prev"):
		if pageIndex > 0 {
			return pageIndex - 1, true
		}
		return pageIndex, true
	}
	return pageIndex, false
}

// menuShowPaginatedResult retains a structured result until explicit return,
// adding N/P only when the complete page would exceed the terminal height.
// The page builder owns localized chrome and any follow-up actions.
func menuShowPaginatedResult(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, page func(config) menuPage, backKey string, repeatHeadline bool) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	pageIndex := 0
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		base := page(cfg)
		build := func(summary []menuRow, index, count int) menuPage {
			p := base
			p.Summary = menuResultWithPageStatus(cfg.lang, summary, index, count)
			// Action sections are part of the fixed result chrome. Account for
			// their height by retaining them on every page.
			p.Footer = menuResultPagerFooter(cfg.lang, backKey, index, count, caps)
			p.Prompt = i18n.T(cfg.lang, "menu.prompt")
			if count > 1 {
				p.OverflowNotice = ""
			} else if p.OverflowNotice == "" {
				p.OverflowNotice = i18n.T(cfg.lang, "menu.overflow")
			}
			return p
		}
		pages := menuPaginateResultRowsWithOptions(base.Summary, caps, build, repeatHeadline)
		pageIndex = min(pageIndex, len(pages)-1)
		renderTerminalMenuPage(opts.Out, caps, build(pages[pageIndex], pageIndex, len(pages)))
		line, ok := menuReadLine(ctx, scanner, opts, caps)
		if !ok {
			return
		}
		choice := strings.TrimSpace(line)
		switch {
		case choice == "0" || strings.EqualFold(choice, "q") || strings.EqualFold(choice, "b") || strings.EqualFold(choice, "back"):
			return
		case strings.EqualFold(choice, "n") || strings.EqualFold(choice, "next"):
			if pageIndex+1 < len(pages) {
				pageIndex++
			}
		case strings.EqualFold(choice, "p") || strings.EqualFold(choice, "prev"):
			if pageIndex > 0 {
				pageIndex--
			}
		default:
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		}
	}
}

func menuResultPage(cfg config, page menuPage, options []menuResultOption) menuPage {
	page.Sections = append([]menuSection{}, page.Sections...)
	if len(options) > 0 {
		rows := make([]menuRow, 0, len(options))
		for _, option := range options {
			if !option.Hidden {
				rows = append(rows, menuRow{Text: option.Key + "  " + i18n.T(cfg.lang, option.LabelKey), Tone: menuToneAction})
			}
		}
		page.Sections = append(page.Sections, menuSection{SeparatorBefore: true, Rows: rows})
	}
	if page.OverflowNotice == "" {
		page.OverflowNotice = i18n.T(cfg.lang, "menu.overflow")
	}
	return page
}

// menuDetailPage shows the raw-but-sanitized execution detail for one result
// and waits for a plain return, so diagnostics never displace the result state
// itself.
func menuDetailPage(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, titleKey string, rows func(config) []menuRow) {
	menuDetailPageBack(ctx, scanner, opts, cfg, titleKey, "menu.result.return", rows)
}

// menuDetailPageBack keeps the same single-frame detail layout but lets the
// caller name where "0" actually goes, so a certificate page does not offer to
// return to the user list. The page is read-only, so it honours the global
// "?/L" keys like every other navigation-level page instead of taking only "0".
// rows is a builder for the same reason: after "L" the frame is rebuilt, and a
// slice captured once would keep the old language's labels under a new footer.
func menuDetailPageBack(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, titleKey, backKey string, rows func(config) []menuRow) {
	menuDetailPageRows(ctx, scanner, opts, cfg, titleKey, backKey, rows)
}

// menuDetailPageRows is menuDetailPageBack for pages whose body is localized
// prose: the builder is re-run after "L" so the whole frame changes language,
// not only its footer.
func menuDetailPageRows(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, titleKey, backKey string, rows func(config) []menuRow, helpKeys ...string) config {
	var help func(config) menuPage
	if len(helpKeys) > 0 {
		help = func(c config) menuPage {
			page := menuPage{Breadcrumb: i18n.T(c.lang, titleKey)}
			for _, key := range helpKeys {
				page.Summary = append(page.Summary, menuHelpNote(c.lang, key))
			}
			return page
		}
	}
	return menuReadonlyPageLoop(ctx, scanner, opts, cfg, func(c config) menuPage {
		caps := detectMenuTerminalCaps(opts.In, opts.Out)
		return menuPage{
			Title:          i18n.T(c.lang, titleKey),
			Summary:        rows(c),
			Footer:         menuShortcutRows(c.lang, caps, "0", backKey),
			OverflowNotice: i18n.T(c.lang, "menu.overflow"),
		}
	}, help, false)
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
