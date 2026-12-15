package cli

import (
	"io"
	"os"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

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
	// MeasureTerminalWrap reserves the physical rows an unwrapped long token
	// occupies through automatic terminal wrapping, but emits its text once.
	// Use for copyable URIs where inserted newlines or indentation would alter
	// the value; unlike Wrap, it never splits the rendered bytes.
	MeasureTerminalWrap bool
	// Aligned marks a pre-measured multi-column fact row whose significant
	// spaces must survive rendering. It is used only after width validation.
	Aligned bool
	Card    bool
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
func detectMenuTerminalCaps(in io.Reader, out io.Writer) (caps menuTerminalCaps) {
	caps = menuTerminalCaps{Columns: 80, Rows: 24}
	defer func() {
		// renderMenuPage clamps too; keep measurement and pagination on the
		// same width when COLUMNS came from the environment on a non-TTY.
		caps.Columns = min(max(caps.Columns, 20), 120)
	}()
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
	// NO_COLOR suppresses styling, not screen management. Without a clear and
	// home sequence, successive pages append in the scrollback and a short
	// terminal can show the previous page's actions above the new result.
	// TERM=dumb remains the opt-out for all escape/control sequences.
	caps.ScreenControl = term != "" && term != "dumb"
	caps.ASCII = os.Getenv("IDLELEO_ASCII") == "1"
	return caps
}

// menuASCIIDecimalDigits converts Unicode decimal digits used by localized
// prompts (for example Persian ۰۱۲۳ and Arabic ٠١٢٣) to the ASCII digits the
// menu's numeric state machine understands. Non-numeric input is returned
// unchanged so ordinary text fields and invalid tokens keep their own
// validation and error behavior.
func menuASCIIDecimalDigits(value string) string {
	var normalized strings.Builder
	normalized.Grow(len(value))
	for _, r := range value {
		if r >= '0' && r <= '9' {
			normalized.WriteRune(r)
			continue
		}
		digit, ok := menuUnicodeDecimalDigit(r)
		if !ok {
			return value
		}
		normalized.WriteByte('0' + digit)
	}
	return normalized.String()
}

func menuUnicodeDecimalDigit(r rune) (byte, bool) {
	for _, entry := range unicode.Nd.R16 {
		if r < rune(entry.Lo) || r > rune(entry.Hi) || entry.Stride == 0 {
			continue
		}
		delta := r - rune(entry.Lo)
		if delta%rune(entry.Stride) == 0 {
			if offset := delta / rune(entry.Stride); offset <= 9 {
				return byte(offset), true
			}
		}
	}
	for _, entry := range unicode.Nd.R32 {
		if r < rune(entry.Lo) || r > rune(entry.Hi) || entry.Stride == 0 {
			continue
		}
		delta := r - rune(entry.Lo)
		if delta%rune(entry.Stride) == 0 {
			if offset := delta / rune(entry.Stride); offset <= 9 {
				return byte(offset), true
			}
		}
	}
	return 0, false
}

// menuAtoi parses only a complete numeric token. Range checks remain with the
// caller and are deliberately unchanged.
func menuAtoi(value string) (int, error) {
	return strconv.Atoi(menuASCIIDecimalDigits(strings.TrimSpace(value)))
}

func envDimension(key string, fallback int) int {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	n, err := menuAtoi(value)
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
	for _, row := range rows {
		if row.NoWrite {
			continue
		}
		text := menuRowDisplayText(row.menuRow, caps)
		if caps.Color {
			if row.AccentMarker {
				text = styleMenuCardMarkers(row.Tone, text)
			} else if row.Bar || row.Card || row.Tone == menuToneInput {
				text = styleMenuCard(row.Tone, text)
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
	available := max(1, width)
	prefix, label := "", text
	if labelStart > 0 {
		prefix = text[:labelStart]
		label = text[labelStart:]
		available = max(1, width-displayColumns(prefix))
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

type renderedMenuRow struct {
	menuRow
	// Bar marks a row that came from page.Footer. Footer rows use the same
	// muted foreground as shortcuts; section actions retain their key accent.
	Bar bool
	// NoWrite reserves a continuation line for automatic terminal wrapping.
	// The source text is emitted by the first row only.
	NoWrite bool
}

func pageRows(page menuPage, width int, includeOverflow bool) []renderedMenuRow {
	return pageRowsForCaps(page, menuTerminalCaps{Columns: width}, includeOverflow)
}

// menuPaginateResultRows splits semantic result rows across bounded terminal
// pages. The page builder owns the localized title, footer, status and prompt,
// so long titles are included in the height calculation. The first result row
// (the headline) is repeated on continuation pages. Rows are never truncated;
// an exceptionally tall row stays intact and the overflow notice remains
// truthful if even an otherwise empty page cannot hold it.
func menuPaginateResultRows(rows []menuRow, caps menuTerminalCaps, build func([]menuRow, int, int) menuPage) [][]menuRow {
	return menuPaginateResultRowsWithOptions(rows, caps, build, true)
}

// menuPaginateResultRowsWithOptions allows task pages whose first row is a
// scope/detail line rather than an outcome headline to disable repetition.
// The builder's fixed action sections are included in every height sample.
func menuPaginateResultRowsWithOptions(rows []menuRow, caps menuTerminalCaps, build func([]menuRow, int, int) menuPage, repeatHeadline bool) [][]menuRow {
	if caps.Rows < 4 {
		caps.Rows = 24
	}
	frameHeight := func(summary []menuRow, count int) int {
		return len(pageRowsForCaps(build(summary, 0, count), caps, false))
	}
	total := frameHeight(rows, 1)
	if total <= caps.Rows {
		return [][]menuRow{append([]menuRow{}, rows...)}
	}

	// Build greedily from the real page renderer. Trying the next semantic row
	// and measuring the complete frame naturally accounts for wrapped titles,
	// section separators, pager status, footer and prompt without constants.
	var pages [][]menuRow
	remaining := append([]menuRow{}, rows...)
	for pageIndex := 0; len(remaining) > 0 || pageIndex == 0; pageIndex++ {
		page := []menuRow{}
		if pageIndex > 0 && repeatHeadline && len(rows) > 1 {
			page = append(page, rows[0])
		}
		consumed := 0
		for len(remaining) > 0 {
			candidate := append(append([]menuRow{}, page...), remaining[0])
			if consumed > 0 && len(pageRowsForCaps(build(candidate, pageIndex, 2), caps, false)) > caps.Rows {
				break
			}
			if consumed == 0 && pageIndex > 0 && len(page) > 0 {
				// A repeated headline is helpful but optional. If fixed follow-up
				// actions leave too little room, omit it on this continuation
				// rather than overflow or hide the first detail row.
				withoutHeadline := candidate[1:]
				if len(pageRowsForCaps(build(withoutHeadline, pageIndex, 2), caps, false)) <= caps.Rows {
					candidate = withoutHeadline
				}
			}
			page = candidate
			remaining = remaining[1:]
			consumed++
		}
		if len(page) == 0 {
			page = append(page, remaining[0])
			remaining = remaining[1:]
		}
		pages = append(pages, page)
	}
	return pages
}

// pageRowsForCaps lays out rows with the same ASCII substitution and width
// reserves that the renderer will apply. Wrapping the terminal-only ASCII text
// (rather than the Unicode source) keeps ASCII fallback glyphs from surviving
// into narrow lines. A shared two-column gutter aligns titles, facts, actions,
// footer and prompt; section boundaries use whitespace rather than rules.
func pageRowsForCaps(page menuPage, caps menuTerminalCaps, includeOverflow bool) []renderedMenuRow {
	width := caps.Columns
	rows := make([]renderedMenuRow, 0, 24)
	const gutter = "  "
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
		if text != "" && text[0] != ' ' && text[0] != '\t' {
			text = gutter + text
		}
		if row.Wrap && !row.Aligned {
			wrapWidth := max(1, width-displayColumns(gutter))
			for _, part := range wrapMenuDescription(text, wrapWidth) {
				rows = append(rows, renderedMenuRow{menuRow: menuRow{Text: part, Tone: row.Tone, AccentMarker: row.AccentMarker, Card: row.Card}})
			}
			return
		}
		if row.MeasureTerminalWrap {
			used := displayColumns(text)
			lineCount := max(1, (used+max(1, width)-1)/max(1, width))
			rows = append(rows, renderedMenuRow{menuRow: menuRow{Text: text, Tone: row.Tone, AccentMarker: row.AccentMarker, Card: row.Card}})
			for i := 1; i < lineCount; i++ {
				rows = append(rows, renderedMenuRow{NoWrite: true})
			}
			return
		}
		if row.Tone == menuToneAction && displayColumns(text) > width {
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
		// Titles and breadcrumbs are content too: a long localized action name
		// must wrap instead of overflowing a 40-column terminal. Keep the title
		// tone on every continuation row.
		add(menuRow{Text: title, Tone: menuToneTitle, Wrap: true})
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
		if (section.SeparatorBefore || section.BlankBefore || i > 0) && len(rows) > 0 && rows[len(rows)-1].Text != "" {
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
		// Declarative page prompts contain the localized label; the renderer
		// owns the same cursor as writeMenuPrompt. Previously the result loops
		// appended that cursor separately, and removing the duplicate prompt
		// also removed the visible marker.
		prompt := strings.TrimSpace(page.Prompt)
		if !strings.HasSuffix(prompt, ">") && !strings.HasSuffix(prompt, "›") {
			prompt += " " + menuPromptCursorForCaps(caps)
		}
		add(menuRow{Text: prompt, Tone: menuToneInput})
	}
	return rows
}

func wrapMenuDescription(text string, width int) []string {
	if width < 1 {
		width = 1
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
		// Preserve the two-column gutter after a numeric action key. Fields
		// normalization below would otherwise turn "1  Update" into "1 Update"
		// while leaving the other unwrapped navigation rows at two spaces.
		prefix := ""
		if len(body) > 3 && body[0] >= '1' && body[0] <= '9' && strings.HasPrefix(body[1:], "  ") {
			prefix = body[:3]
			body = body[3:]
		}
		available := width - indentWidth - displayColumns(prefix)
		if available < 1 {
			available = 1
		}
		continuationIndent := indent + strings.Repeat(" ", displayColumns(prefix))
		words := strings.Fields(body)
		// French and several RTL locales put a space before closing punctuation.
		// Keep such tokens with the preceding word so a narrow terminal cannot
		// start a line with a lone semicolon, comma, colon or bracket.
		joined := make([]string, 0, len(words))
		for _, word := range words {
			r, _ := utf8.DecodeRuneInString(word)
			if len(joined) > 0 && strings.ContainsRune(";,.:!?)]}،؛،。、，；：！？）〕」』】", r) {
				joined[len(joined)-1] += " " + word
				continue
			}
			joined = append(joined, word)
		}
		words = joined
		// Keep a leading status marker attached to the first word so a narrow
		// result row cannot leave "!" or "✓" alone on its own line.
		if len(words) > 1 && (words[0] == "!" || words[0] == "✓" || words[0] == "×" || words[0] == "✗" || words[0] == "●" || words[0] == "○") {
			words[1] = words[0] + " " + words[1]
			words = words[1:]
		}
		line := indent + prefix
		used := 0
		for _, word := range words {
			wordWidth := displayColumns(word)
			if used > 0 && used+1+wordWidth > available {
				result = append(result, line)
				line = continuationIndent
				used = 0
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
				line = continuationIndent
				used = 0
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
	labelStart := menuActionLabelStart(text)
	keyStart := len(text) - len(strings.TrimLeft(text, " \t"))
	if labelStart > keyStart {
		key := text[keyStart : keyStart+1]
		return text[:keyStart] + "\x1b[36m" + key + "\x1b[0m" + text[keyStart+1:]
	}
	return styleMenuRow(menuToneAction, text)
}

func menuActionLabelStart(text string) int {
	start := len(text) - len(strings.TrimLeft(text, " \t"))
	if start >= len(text) || !isMenuActionKey(text[start]) {
		return 0
	}
	end := start + 1
	if end >= len(text) || text[end] != ' ' && text[end] != '\t' {
		return 0
	}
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

// styleMenuCard styles a semantic row without changing the terminal background.
// The design reference leaves page surfaces to the operator's theme; status
// colour is an enhancement and the localized status text remains authoritative.
func styleMenuCard(tone menuTone, text string) string {
	return "\x1b[" + menuCardForeground(tone) + "m" + text + "\x1b[0m"
}

func menuCardForeground(tone menuTone) string {
	switch tone {
	case menuToneTitle, menuToneInput:
		return "1"
	case menuToneSuccess:
		return "32"
	case menuToneHealthy:
		return "32;1"
	case menuToneWarning:
		return "33"
	case menuToneError:
		return "31"
	case menuToneMuted, menuToneShortcut:
		return "2"
	default:
		return "0"
	}
}

func styleMenuCardMarkers(tone menuTone, text string) string {
	base := "\x1b[" + menuCardForeground(tone) + "m"
	markerStart := len(text) - len(strings.TrimLeft(text, " "))
	markerBytes := 0
	if strings.HasPrefix(text[markerStart:], "● ") {
		markerBytes = len("●")
	} else if strings.HasPrefix(text[markerStart:], "* ") {
		markerBytes = 1
	}
	if markerBytes == 0 {
		return base + text + "\x1b[0m"
	}
	markerEnd := markerStart + markerBytes
	return base + text[:markerStart] + "\x1b[32;1m" + text[markerStart:markerEnd] + "\x1b[0m" + base + text[markerEnd:] + "\x1b[0m"
}
