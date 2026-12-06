package cli

import (
	"io"
	"os"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/sys/unix"
)

// menuTone describes presentation only. Text remains ordinary UTF-8 and is
// never used to decide whether an operation succeeded.
type menuTone uint8

const (
	menuToneNormal menuTone = iota
	menuToneTitle
	menuToneAction
	menuToneMuted
	menuToneSuccess
	menuToneHealthy
	menuToneWarning
	menuToneError
	menuToneShortcut
	menuToneInput
)

// menuTerminalCaps is a snapshot of the terminal at the start of one menu
// session. Width is capped for layout; Rows is used only to announce scroll
// requirements. Interactive capable terminals are cleared before each new
// page; output and non-interactive streams remain append-only.
type menuTerminalCaps struct {
	Columns       int
	Rows          int
	TTY           bool
	Color         bool
	ASCII         bool
	ScreenControl bool
}

// menuRow is a single semantic row. Wrap should be true only for explanatory
// prose; identifiers, paths, URIs, commands and machine output stay intact.
// Newlines in Text are preserved as explicit rows.
type menuRow struct {
	Text         string
	ASCIIText    string // Optional terminal-only alternative; original Text is untouched.
	Tone         menuTone
	AccentMarker bool // Color leading ●/* markers without coloring the full status sentence.
	Wrap         bool
	Card         bool
}

// menuSection groups related rows. BlankBefore adds one visual gap before the
// section without flattening row indentation or explicit empty rows.
type menuSection struct {
	Rows            []menuRow
	BlankBefore     bool
	SeparatorBefore bool
}

// menuPage is the presentational contract shared by home, task, preview and
// result pages. OverflowNotice must already be localized by the caller.
type menuPage struct {
	Title          string
	Breadcrumb     string
	Summary        []menuRow
	Sections       []menuSection
	Footer         []menuRow
	Prompt         string
	OverflowNotice string
}

// menuRenderInfo lets callers report layout constraints in their own language
// or tests assert that a short terminal has an explicit scroll affordance.
type menuRenderInfo struct {
	RowsWritten int
	NeedsScroll bool
}

// detectMenuTerminalCaps requires usable terminal ioctls on both streams.
// Character devices such as /dev/null are not treated as terminals.
func detectMenuTerminalCaps(in io.Reader, out io.Writer) menuTerminalCaps {
	caps := menuTerminalCaps{Columns: 80, Rows: 24}
	inFile, inOK := in.(*os.File)
	outFile, outOK := out.(*os.File)
	if !inOK || !outOK || !hasTerminalWindow(inFile) || !hasTerminalWindow(outFile) {
		caps.Columns = envDimension("COLUMNS", caps.Columns)
		caps.Rows = envDimension("LINES", caps.Rows)
		caps.ASCII = os.Getenv("IDLELEO_ASCII") == "1"
		return caps
	}
	winsize, err := unix.IoctlGetWinsize(int(outFile.Fd()), unix.TIOCGWINSZ)
	if err != nil || winsize.Col == 0 || winsize.Row == 0 {
		caps.Columns = envDimension("COLUMNS", caps.Columns)
		caps.Rows = envDimension("LINES", caps.Rows)
		caps.ASCII = os.Getenv("IDLELEO_ASCII") == "1"
		return caps
	}
	caps.TTY = true
	caps.Columns = min(max(int(winsize.Col), 20), 120)
	caps.Rows = int(winsize.Row)
	term := strings.TrimSpace(os.Getenv("TERM"))
	_, noColor := os.LookupEnv("NO_COLOR")
	caps.Color = term != "" && term != "dumb" && !noColor
	caps.ScreenControl = caps.Color
	caps.ASCII = os.Getenv("IDLELEO_ASCII") == "1"
	return caps
}

func envDimension(key string, fallback int) int {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 20 || n > 1000 {
		return fallback
	}
	return n
}

func hasTerminalWindow(file *os.File) bool {
	if file == nil {
		return false
	}
	winsize, err := unix.IoctlGetWinsize(int(file.Fd()), unix.TIOCGWINSZ)
	return err == nil && winsize.Col > 0 && winsize.Row > 0
}

// renderMenuPage writes a bounded page. Only rows explicitly marked Wrap are
// soft-wrapped; other strings are emitted byte-for-byte apart from
// terminal-control filtering and optional decorative ASCII substitutions.
func renderMenuPage(out io.Writer, caps menuTerminalCaps, page menuPage) menuRenderInfo {
	if caps.Columns < 20 {
		caps.Columns = 80
	}
	if caps.Columns > 120 {
		caps.Columns = 120
	}
	if caps.Rows < 1 {
		caps.Rows = 24
	}
	if caps.TTY && caps.ScreenControl {
		if _, err := io.WriteString(out, "\x1b[2J\x1b[H"); err != nil {
			return menuRenderInfo{}
		}
	}
	rows := pageRowsForCaps(page, caps, false)
	info := menuRenderInfo{RowsWritten: len(rows)}
	info.NeedsScroll = len(rows) > caps.Rows
	if info.NeedsScroll && page.OverflowNotice != "" {
		rows = pageRowsForCaps(page, caps, true)
		info.RowsWritten = len(rows)
	}
	for i, row := range rows {
		text := menuRowDisplayText(row.menuRow, caps)
		if caps.Color {
			if row.Bar || row.Card || row.Tone == menuToneInput {
				cardWidth := min(caps.Columns, displayColumns(text)+4)
				if row.Card {
					start := i
					for start > 0 && rows[start-1].Card {
						start--
					}
					cardWidth = menuCardRunWidth(rows, start, caps)
				}
				if row.AccentMarker {
					text = styleMenuCardMarkers(row.Tone, text, cardWidth)
				} else {
					text = styleMenuCard(row.Tone, text, cardWidth)
				}
			} else if row.Tone == menuToneAction {
				text = styleMenuAction(text)
			} else if row.Tone != menuToneNormal {
				text = styleMenuRow(row.Tone, text)
			}
		}
		if _, err := io.WriteString(out, text+"\n"); err != nil {
			break
		}
	}
	return info
}

func menuRowDisplayText(row menuRow, caps menuTerminalCaps) string {
	text := row.Text
	if caps.ASCII {
		if row.ASCIIText != "" {
			text = row.ASCIIText
		}
		text = strings.ReplaceAll(text, "─", "-")
		text = strings.ReplaceAll(text, "│", "|")
	}
	return sanitizeMenuText(text)
}

// wrapMenuAction wraps only the label of an action row, preserving the key and
// its separator on the first line and indenting continuations under the label.
func wrapMenuAction(text string, width int) []string {
	labelStart := menuActionLabelStart(text)
	available := max(1, width-2)
	prefix, label := "", text
	if labelStart > 0 {
		prefix = text[:labelStart]
		label = text[labelStart:]
		available = max(1, width-2-displayColumns(prefix))
	}
	parts := wrapMenuDescription(label, available)
	if len(parts) == 0 {
		return []string{text}
	}
	indent := strings.Repeat(" ", displayColumns(prefix))
	lines := make([]string, 0, len(parts))
	lines = append(lines, prefix+parts[0])
	for _, part := range parts[1:] {
		lines = append(lines, indent+part)
	}
	return lines
}

// menuCardRunWidth gives adjacent status/result rows one shared local panel
// width. This preserves the layered-card hierarchy without painting a full
// terminal row or leaving each line with a visibly different right edge.
func menuCardRunWidth(rows []renderedMenuRow, start int, caps menuTerminalCaps) int {
	contentWidth := 0
	for i := start; i < len(rows) && rows[i].Card; i++ {
		contentWidth = max(contentWidth, displayColumns(menuRowDisplayText(rows[i].menuRow, caps)))
	}
	return min(caps.Columns, contentWidth+4)
}

type renderedMenuRow struct {
	menuRow
	// Bar marks a row that came from page.Footer. Footer rows are drawn as a
	// full-width bar; a shortcut-toned row inside a section (the "0  Cancel"
	// option) must stay a plain row, otherwise the option list reads as if the
	// cancel choice were indented two columns relative to "1".
	Bar bool
}

func pageRows(page menuPage, width int, includeOverflow bool) []renderedMenuRow {
	return pageRowsForCaps(page, menuTerminalCaps{Columns: width}, includeOverflow)
}

// pageRowsForCaps lays out rows with the same ASCII substitution and width
// reserves that the renderer will apply. Wrapping the terminal-only ASCII text
// (rather than the Unicode source) keeps ASCII fallback glyphs from surviving
// into narrow lines, and reserving the action-badge and card padding columns
// keeps styled rows inside the terminal.
func pageRowsForCaps(page menuPage, caps menuTerminalCaps, includeOverflow bool) []renderedMenuRow {
	width := caps.Columns
	rows := make([]renderedMenuRow, 0, 24)
	// A section rule spans the content it groups, the way the layered reference
	// separates blocks inside one panel. Measuring the page keeps a 28-column
	// stub from floating under a wide two-column status card, and the cap keeps
	// the rule from ever outgrowing the terminal.
	contentWidth := 0
	measure := func(list []menuRow) {
		for _, row := range list {
			contentWidth = max(contentWidth, displayColumns(menuRowDisplayText(row, caps)))
		}
	}
	measure(page.Summary)
	measure(page.Footer)
	for _, section := range page.Sections {
		measure(section.Rows)
	}
	dividerWidth := min(max(1, width-2), max(28, contentWidth))
	add := func(row menuRow) {
		if row.Text == "" {
			rows = append(rows, renderedMenuRow{menuRow: menuRow{Text: "", Tone: row.Tone}})
			return
		}
		source := row.Text
		if caps.ASCII {
			if row.ASCIIText != "" {
				source = row.ASCIIText
			}
			source = strings.ReplaceAll(source, "─", "-")
		}
		text := sanitizeMenuText(source)
		if row.Wrap {
			wrapWidth := width
			if row.Card {
				// Card styling adds two columns on each side at render time.
				// Reserve that space before wrapping so the padded line stays
				// inside the terminal instead of wrapping at its right edge.
				wrapWidth = max(1, width-4)
			}
			for _, part := range wrapMenuDescription(text, wrapWidth) {
				rows = append(rows, renderedMenuRow{menuRow: menuRow{Text: part, Tone: row.Tone, AccentMarker: row.AccentMarker, Card: row.Card}})
			}
			return
		}
		if row.Tone == menuToneAction && displayColumns(text)+2 > width {
			// styleMenuAction draws the key with one padding space on each
			// side, so the label must leave two columns for that badge.
			for _, part := range wrapMenuAction(text, width) {
				rows = append(rows, renderedMenuRow{menuRow: menuRow{Text: part, Tone: row.Tone, AccentMarker: row.AccentMarker, Card: row.Card}})
			}
			return
		}
		parts := strings.Split(text, "\n")
		for i, part := range parts {
			line := menuRow{Text: part, Tone: row.Tone, AccentMarker: row.AccentMarker, Card: row.Card}
			if !caps.ASCII && (len(parts) == 1 || i == 0) {
				line.ASCIIText = row.ASCIIText
			}
			rows = append(rows, renderedMenuRow{menuRow: line})
		}
	}
	if page.Title != "" || page.Breadcrumb != "" {
		title := page.Title
		if page.Breadcrumb != "" {
			if title != "" {
				title += " / "
			}
			title += page.Breadcrumb
		}
		add(menuRow{Text: title, Tone: menuToneTitle})
		rows = append(rows, renderedMenuRow{menuRow: menuRow{Text: ""}})
	}
	if includeOverflow && page.OverflowNotice != "" {
		add(menuRow{Text: page.OverflowNotice, Tone: menuToneMuted, Wrap: true})
	}
	for _, row := range page.Summary {
		add(row)
	}
	if len(page.Summary) > 0 && len(page.Sections) > 0 {
		rows = append(rows, renderedMenuRow{menuRow: menuRow{Text: ""}})
	}
	for i, section := range page.Sections {
		if len(section.Rows) == 0 {
			continue
		}
		if section.SeparatorBefore && len(rows) > 0 {
			if rows[len(rows)-1].Text != "" {
				rows = append(rows, renderedMenuRow{menuRow: menuRow{Text: ""}})
			}
			// Keep section boundaries visible without turning a compact terminal
			// menu into a table. The rule tracks the content width measured
			// above so it frames the block it separates.
			divider := strings.Repeat("─", dividerWidth)
			if displayColumns(divider) > width {
				divider = strings.Repeat("-", width)
			}
			rows = append(rows, renderedMenuRow{menuRow: menuRow{Text: divider, Tone: menuToneMuted}})
		} else if section.BlankBefore && len(rows) > 0 {
			if rows[len(rows)-1].Text != "" {
				rows = append(rows, renderedMenuRow{menuRow: menuRow{Text: ""}})
			}
		} else if i > 0 && len(rows) > 0 && rows[len(rows)-1].Text != "" {
			rows = append(rows, renderedMenuRow{menuRow: menuRow{Text: ""}})
		}
		for _, row := range section.Rows {
			add(row)
		}
	}
	if len(page.Footer) > 0 {
		if len(rows) > 0 && rows[len(rows)-1].Text != "" {
			rows = append(rows, renderedMenuRow{menuRow: menuRow{Text: ""}})
		}
		footerStart := len(rows)
		for _, row := range page.Footer {
			add(row)
		}
		for i := footerStart; i < len(rows); i++ {
			rows[i].Bar = true
		}
	}
	if page.Prompt != "" {
		if len(rows) > 0 && rows[len(rows)-1].Text != "" {
			rows = append(rows, renderedMenuRow{menuRow: menuRow{Text: ""}})
		}
		// Page-level prompts share the same input card treatment as the live
		// prompt written by writeMenuPrompt, so every page reads consistently.
		// The caller owns the exact string (including whether it carries the
		// cursor): menuTerminal tests pin the prompt as the final output row.
		add(menuRow{Text: page.Prompt, Tone: menuToneInput})
	}
	return rows
}

func wrapMenuDescription(text string, width int) []string {
	if width < 20 {
		width = 80
	}
	var result []string
	for _, explicit := range strings.Split(text, "\n") {
		indent := explicit[:len(explicit)-len(strings.TrimLeft(explicit, " \t"))]
		body := strings.TrimLeft(explicit, " \t")
		if body == "" {
			result = append(result, indent)
			continue
		}
		indentWidth := displayColumns(indent)
		available := width - indentWidth
		if available < 1 {
			available = 1
		}
		words := strings.Fields(body)
		line := indent
		used := 0
		for _, word := range words {
			wordWidth := displayColumns(word)
			if used > 0 && used+1+wordWidth > available {
				result = append(result, line)
				line, used = indent, 0
			}
			if used > 0 {
				line += " "
				used++
			}
			if wordWidth <= available {
				line += word
				used += wordWidth
				continue
			}
			chunks := splitDisplayWord(word, available)
			for _, chunk := range chunks[:len(chunks)-1] {
				result = append(result, line+chunk)
				line, used = indent, 0
			}
			line += chunks[len(chunks)-1]
			used += displayColumns(chunks[len(chunks)-1])
		}
		result = append(result, line)
	}
	return result
}

func sanitizeMenuText(value string) string {
	var b strings.Builder
	for _, r := range value {
		if r == '\n' || r == '\t' || r == '\r' {
			if r == '\r' {
				continue
			}
			b.WriteRune(r)
			continue
		}
		if unicode.IsControl(r) || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func styleMenuRow(tone menuTone, text string) string {
	code := "0"
	switch tone {
	case menuToneTitle:
		code = "1;36"
	case menuToneAction:
		// Keep navigation easy to scan without making every menu item bold.
		code = "36"
	case menuToneMuted:
		code = "2"
	case menuToneSuccess:
		code = "32"
	case menuToneHealthy:
		code = "32;1"
	case menuToneWarning:
		code = "33"
	case menuToneError:
		code = "31"
	case menuToneShortcut:
		code = "2"
	case menuToneInput:
		code = "1"
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

// styleMenuAction accents only a one-character navigation key. Keeping the
// label on the terminal's default plane avoids making every navigation row a
// card while preserving a clear scan target in color terminals.
func styleMenuAction(text string) string {
	if labelStart := menuActionLabelStart(text); labelStart > 0 {
		key := text[:1]
		return "\x1b[36m" + key + "\x1b[0m" + text[1:]
	}
	return styleMenuRow(menuToneAction, text)
}

func menuActionLabelStart(text string) int {
	if len(text) < 3 || !isMenuActionKey(text[0]) {
		return 0
	}
	if text[1] != ' ' && text[1] != '\t' {
		return 0
	}
	end := 1
	for end < len(text) && (text[end] == ' ' || text[end] == '\t') {
		end++
	}
	if end == len(text) {
		return 0
	}
	return end
}

func isMenuActionKey(value byte) bool {
	return value >= '0' && value <= '9' || value >= 'A' && value <= 'Z' || value >= 'a' && value <= 'z'
}

func styleMenuCard(tone menuTone, text string, width int) string {
	fg, bg := menuCardPalette(tone)
	const sidePadding = 2
	text = strings.Repeat(" ", sidePadding) + text
	cardWidth := width
	if pad := cardWidth - displayColumns(text); pad > 0 {
		text += strings.Repeat(" ", pad)
	}
	return "\x1b[48;5;" + bg + ";" + fg + "m" + text + "\x1b[0m"
}

func menuCardPalette(tone menuTone) (fg, bg string) {
	fg, bg = "97", "238"
	switch tone {
	case menuToneTitle, menuToneInput:
		fg = "1;97"
		bg = "236"
	case menuToneSuccess:
		fg, bg = "92", "22"
	case menuToneHealthy:
		// Short affirmative rows outside the home status card use this tone.
		fg, bg = "92", "238"
	case menuToneWarning:
		fg, bg = "93", "58"
	case menuToneError:
		fg, bg = "91", "52"
	case menuToneMuted, menuToneShortcut:
		fg = "37"
		if tone == menuToneShortcut {
			bg = "235"
		}
	}
	return fg, bg
}

func styleMenuCardMarkers(tone menuTone, text string, width int) string {
	fg, bg := menuCardPalette(tone)
	const sidePadding = 2
	text = strings.Repeat(" ", sidePadding) + text
	if pad := width - displayColumns(text); pad > 0 {
		text += strings.Repeat(" ", pad)
	}
	base := "\x1b[48;5;" + bg + ";" + fg + "m"
	markerStart := len("  ")
	markerBytes := 0
	if strings.HasPrefix(text[markerStart:], "● ") {
		markerBytes = len("●")
	} else if strings.HasPrefix(text[markerStart:], "* ") {
		markerBytes = 1
	}
	if markerBytes == 0 {
		return base + text + "\x1b[0m"
	}
	return base + text[:markerStart] + "\x1b[92m" + text[markerStart:markerStart+markerBytes] + base + text[markerStart+markerBytes:] + "\x1b[0m"
}
