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
	menuToneWarning
	menuToneError
	menuToneShortcut
	menuToneInput
)

// menuTerminalCaps is a snapshot of the terminal at the start of one menu
// session. Width is capped for layout; Rows is used only to announce scroll
// requirements. Rendering never clears the user's terminal or switches to an
// alternate screen.
type menuTerminalCaps struct {
	Columns int
	Rows    int
	TTY     bool
	Color   bool
	ASCII   bool
}

// menuRow is a single semantic row. Wrap should be true only for explanatory
// prose; identifiers, paths, URIs, commands and machine output stay intact.
// Newlines in Text are preserved as explicit rows.
type menuRow struct {
	Text      string
	ASCIIText string // Optional terminal-only alternative; original Text is untouched.
	Tone      menuTone
	Wrap      bool
	Card      bool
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

// renderMenuPage writes a bounded, append-only page. Only rows explicitly
// marked Wrap are soft-wrapped; other strings are emitted byte-for-byte apart
// from terminal-control filtering and optional decorative ASCII substitutions.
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
	rows := pageRows(page, caps.Columns, false)
	info := menuRenderInfo{RowsWritten: len(rows)}
	info.NeedsScroll = len(rows) > caps.Rows
	if info.NeedsScroll && page.OverflowNotice != "" {
		rows = pageRows(page, caps.Columns, true)
		info.RowsWritten = len(rows)
	}
	for _, row := range rows {
		text := row.Text
		if caps.ASCII {
			if row.ASCIIText != "" {
				text = row.ASCIIText
			}
			text = strings.ReplaceAll(text, "─", "-")
		}
		text = sanitizeMenuText(text)
		if caps.Color {
			if row.Card || row.Tone == menuToneShortcut || row.Tone == menuToneInput {
				text = styleMenuCard(row.Tone, text, caps.Columns)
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

type renderedMenuRow struct {
	menuRow
}

func pageRows(page menuPage, width int, includeOverflow bool) []renderedMenuRow {
	rows := make([]renderedMenuRow, 0, 24)
	add := func(row menuRow) {
		if row.Text == "" {
			rows = append(rows, renderedMenuRow{menuRow{Text: "", Tone: row.Tone}})
			return
		}
		text := sanitizeMenuText(row.Text)
		if row.Wrap {
			for _, part := range wrapMenuDescription(text, width) {
				rows = append(rows, renderedMenuRow{menuRow{Text: part, Tone: row.Tone, Card: row.Card}})
			}
			return
		}
		parts := strings.Split(text, "\n")
		for i, part := range parts {
			line := menuRow{Text: part, Tone: row.Tone, Card: row.Card}
			if len(parts) == 1 || i == 0 {
				line.ASCIIText = row.ASCIIText
			}
			rows = append(rows, renderedMenuRow{line})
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
		rows = append(rows, renderedMenuRow{menuRow{Text: ""}})
	}
	if includeOverflow && page.OverflowNotice != "" {
		add(menuRow{Text: page.OverflowNotice, Tone: menuToneMuted, Wrap: true})
	}
	for _, row := range page.Summary {
		add(row)
	}
	if len(page.Summary) > 0 && len(page.Sections) > 0 {
		rows = append(rows, renderedMenuRow{menuRow{Text: ""}})
	}
	for i, section := range page.Sections {
		if len(section.Rows) == 0 {
			continue
		}
		if section.SeparatorBefore && len(rows) > 0 {
			if rows[len(rows)-1].Text != "" {
				rows = append(rows, renderedMenuRow{menuRow{Text: ""}})
			}
			divider := strings.Repeat("─", min(width, 80))
			if displayColumns(divider) > width {
				divider = strings.Repeat("-", width)
			}
			rows = append(rows, renderedMenuRow{menuRow{Text: divider, Tone: menuToneMuted}})
		} else if section.BlankBefore && len(rows) > 0 {
			if rows[len(rows)-1].Text != "" {
				rows = append(rows, renderedMenuRow{menuRow{Text: ""}})
			}
		} else if i > 0 && len(rows) > 0 && rows[len(rows)-1].Text != "" {
			rows = append(rows, renderedMenuRow{menuRow{Text: ""}})
		}
		for _, row := range section.Rows {
			add(row)
		}
	}
	if len(page.Footer) > 0 {
		if len(rows) > 0 && rows[len(rows)-1].Text != "" {
			rows = append(rows, renderedMenuRow{menuRow{Text: ""}})
		}
		for _, row := range page.Footer {
			add(row)
		}
	}
	if page.Prompt != "" {
		if len(rows) > 0 && rows[len(rows)-1].Text != "" {
			rows = append(rows, renderedMenuRow{menuRow{Text: ""}})
		}
		add(menuRow{Text: page.Prompt, Tone: menuToneAction})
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
		code = "1"
	case menuToneMuted:
		code = "2"
	case menuToneSuccess:
		code = "32"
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

func styleMenuCard(tone menuTone, text string, width int) string {
	fg := "97"
	switch tone {
	case menuToneTitle, menuToneInput:
		fg = "1;97"
	case menuToneSuccess:
		fg = "32"
	case menuToneWarning:
		fg = "33"
	case menuToneError:
		fg = "31"
	case menuToneMuted, menuToneShortcut:
		fg = "37"
	}
	const sidePadding = 2
	text = strings.Repeat(" ", sidePadding) + text
	cardWidth := min(width, displayColumns(text)+sidePadding)
	if pad := cardWidth - displayColumns(text); pad > 0 {
		text += strings.Repeat(" ", pad)
	}
	return "\x1b[48;5;238;" + fg + "m" + text + "\x1b[0m"
}
