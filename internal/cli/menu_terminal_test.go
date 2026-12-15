package cli

import (
	"bytes"
	"os"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func TestRenderMenuPagePreservesStructureAndWrapsOnlyDescriptions(t *testing.T) {
	page := menuPage{
		Title: "Idleleo / Xray Manager",
		Summary: []menuRow{
			{Text: "  Xray: running"},
			{Text: "    Nginx: running"},
		},
		Sections: []menuSection{
			{Rows: []menuRow{
				{Text: "  1  Nodes and sharing"},
				{Text: "  This explanatory sentence contains enough words to wrap in a narrow terminal.", Wrap: true},
				{Text: "  /a/very/long/path/that/must/not/be/truncated/or/wrapped"},
			}},
		},
		Prompt: "Choose > ",
	}
	var out bytes.Buffer
	info := renderMenuPage(&out, menuTerminalCaps{Columns: 40, Rows: 24}, page)
	text := out.String()
	if info.NeedsScroll {
		t.Fatalf("unexpected scroll notice: %+v", info)
	}
	for _, want := range []string{
		"Idleleo / Xray Manager\n\n",
		"  Xray: running\n",
		"    Nginx: running\n",
		"  1  Nodes and sharing\n",
		"  This explanatory sentence",
		"  /a/very/long/path/that/must/not/be/truncated/or/wrapped\n",
		"Choose >\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("rendered page omitted %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "  Xray: running\nNginx") {
		t.Fatalf("row indentation was flattened:\n%s", text)
	}
	if strings.Contains(text, "path/that/must/not/be/truncated/\n") {
		t.Fatalf("non-description value was wrapped:\n%s", text)
	}
}

func TestRenderMenuPageClearsInteractiveScreenButNotCapturedOutput(t *testing.T) {
	page := menuPage{Title: "Maintenance", Prompt: "Choose > "}
	var interactive bytes.Buffer
	renderMenuPage(&interactive, menuTerminalCaps{Columns: 80, Rows: 24, TTY: true, ScreenControl: true}, page)
	if !strings.HasPrefix(interactive.String(), "\x1b[2J\x1b[H") {
		t.Fatalf("interactive page did not clear and home the terminal: %q", interactive.String())
	}
	var plain bytes.Buffer
	renderMenuPage(&plain, menuTerminalCaps{Columns: 80, Rows: 24}, page)
	if strings.Contains(plain.String(), "\x1b[2J") || !strings.HasPrefix(plain.String(), "  Maintenance") {
		t.Fatalf("non-interactive output changed: %q", plain.String())
	}
	var dumb bytes.Buffer
	renderMenuPage(&dumb, menuTerminalCaps{Columns: 80, Rows: 24, TTY: true}, page)
	if strings.Contains(dumb.String(), "\x1b[2J") {
		t.Fatalf("terminal without screen-control capability was cleared: %q", dumb.String())
	}
}

func TestRenderMenuPageWidthsAndScrollNotice(t *testing.T) {
	description := "  " + strings.Repeat("wide ", 30)
	rowsByWidth := map[int]int{}
	for _, columns := range []int{40, 80, 120, 160} {
		page := menuPage{
			Title:          "Maintenance",
			Sections:       []menuSection{{Rows: []menuRow{{Text: description, Wrap: true}}}},
			OverflowNotice: "Content exceeds terminal height; scroll up to review.",
			Prompt:         "Choose > ",
		}
		var out bytes.Buffer
		info := renderMenuPage(&out, menuTerminalCaps{Columns: columns, Rows: 4}, page)
		text := out.String()
		if !info.NeedsScroll {
			t.Fatalf("columns=%d expected a scroll affordance: %+v", columns, info)
		}
		if !strings.Contains(text, "Content exceeds terminal height") {
			t.Errorf("columns=%d omitted scroll affordance", columns)
		}
		if !strings.HasSuffix(text, strings.TrimSpace(page.Prompt)+"\n") {
			t.Errorf("columns=%d did not leave prompt as final output row: %q", columns, text)
		}
		rowsByWidth[columns] = info.RowsWritten
	}
	if rowsByWidth[120] != rowsByWidth[160] {
		t.Errorf("content width should be capped at 120 columns: 120=%d rows, 160=%d rows", rowsByWidth[120], rowsByWidth[160])
	}
}

func TestRenderMenuPageColorAndASCIIArePresentationOnly(t *testing.T) {
	page := menuPage{
		Title: "节点 › 证书",
		Sections: []menuSection{{Rows: []menuRow{
			{Text: "✓ 证书有效", ASCIIText: "[OK] certificate valid", Tone: menuToneSuccess},
			{Text: "https://host.example/a›b?path=/tmp/c·d", Tone: menuToneNormal},
		}}},
		Prompt: "选择 > ",
	}
	var out bytes.Buffer
	renderMenuPage(&out, menuTerminalCaps{Columns: 80, Rows: 24, ASCII: true}, page)
	text := out.String()
	if strings.Contains(text, "\x1b[") {
		t.Fatalf("plain mode emitted ANSI: %q", text)
	}
	if !strings.Contains(text, "[OK] certificate valid") {
		t.Fatalf("ASCII alternative missing: %q", text)
	}
	if !strings.Contains(text, "https://host.example/a›b?path=/tmp/c·d") {
		t.Fatalf("machine value changed in ASCII mode: %q", text)
	}
}

func TestRenderMenuPageUsesGutterWhitespaceAndSemanticForeground(t *testing.T) {
	page := menuPage{
		Title:    "Home",
		Summary:  []menuRow{{Text: "Xray: running", Tone: menuToneSuccess, Card: true}},
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{{Text: "1  Nodes"}}}},
		Footer:   []menuRow{{Text: "0  Exit", Tone: menuToneShortcut}},
		Prompt:   "Choose > ",
	}
	var color bytes.Buffer
	renderMenuPage(&color, menuTerminalCaps{Columns: 40, Rows: 24, Color: true}, page)
	if !strings.Contains(color.String(), "\x1b[32m  Xray: running\x1b[0m") {
		t.Fatalf("status foreground/gutter missing: %q", color.String())
	}
	if strings.Contains(color.String(), "48;") {
		t.Fatalf("menu forced a terminal background: %q", color.String())
	}
	for _, tc := range []struct {
		tone menuTone
		ansi string
	}{{menuToneSuccess, "32m"}, {menuToneWarning, "33m"}, {menuToneError, "31m"}} {
		got := styleMenuCard(tc.tone, "status")
		if !strings.Contains(got, "\x1b["+tc.ansi) || strings.Contains(got, "48;") {
			t.Errorf("tone %d lacks semantic foreground or sets a background: %q", tc.tone, got)
		}
	}
	var plain bytes.Buffer
	renderMenuPage(&plain, menuTerminalCaps{Columns: 40, Rows: 24, ASCII: true}, page)
	if strings.Contains(plain.String(), "\x1b[") || strings.ContainsAny(plain.String(), "─│") {
		t.Fatalf("ASCII/plain layout emitted ANSI or Unicode rules: %q", plain.String())
	}
	for _, want := range []string{"  Home", "  Xray: running", "  1  Nodes", "  0  Exit", "  Choose >"} {
		if !strings.Contains(plain.String(), want+"\n") {
			t.Errorf("row %q lacks the shared gutter: %q", want, plain.String())
		}
	}
}

func TestRenderMenuPageSeparatesSectionsWithWhitespace(t *testing.T) {
	page := menuPage{
		Title:    "Home",
		Summary:  []menuRow{{Text: "Status"}},
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{{Text: "1  Nodes"}}}},
	}
	for _, width := range []int{40, 80, 120} {
		t.Run(strconv.Itoa(width), func(t *testing.T) {
			var out bytes.Buffer
			renderMenuPage(&out, menuTerminalCaps{Columns: width, Rows: 24}, page)
			for _, line := range strings.Split(out.String(), "\n") {
				trimmed := strings.TrimSpace(line)
				if trimmed != "" && (strings.Trim(trimmed, "─") == "" || strings.Trim(trimmed, "-") == "") {
					t.Fatalf("decorative section rule remains at width %d: %q", width, out.String())
				}
			}
			if !strings.Contains(out.String(), "  Status\n\n  1  Nodes\n") {
				t.Fatalf("section lacks one visible blank separation: %q", out.String())
			}
		})
	}
}

func TestHealthyStatusUsesGreenMarkerOnDefaultBackground(t *testing.T) {
	got := styleMenuCardMarkers(menuToneHealthy, "  ● Xray: active")
	if !strings.Contains(got, "\x1b[32;1m●\x1b[0m") || strings.Contains(got, "48;") {
		t.Fatalf("healthy marker should be green on the terminal default: %q", got)
	}
}

func TestMenuRowsDoNotPaintBackgroundsOrFullWidthPanels(t *testing.T) {
	page := menuPage{
		Title:    "Home",
		Summary:  []menuRow{{Text: "Xray: active", Tone: menuToneSuccess, Card: true}},
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{{Text: "1  Nodes"}}}},
	}
	var out bytes.Buffer
	renderMenuPage(&out, menuTerminalCaps{Columns: 120, Rows: 40, Color: true}, page)
	text := out.String()
	if strings.Contains(text, "48;") || strings.Contains(text, strings.Repeat(" ", 60)) {
		t.Fatalf("menu painted a background or padded a full-width panel: %q", text)
	}
	if strings.Contains(text, strings.Repeat("─", 20)) {
		t.Fatalf("decorative divider remains: %q", text)
	}
}

func TestWrappedRowsStayWithinTerminalWidthWithSharedGutter(t *testing.T) {
	page := menuPage{Summary: []menuRow{{
		Text: "This changes the client-facing entry port; it is separate from the Xray inbound port.",
		Tone: menuToneMuted, Wrap: true, Card: true,
	}}}
	for _, width := range []int{40, 80, 120} {
		t.Run(strconv.Itoa(width), func(t *testing.T) {
			for i, row := range pageRows(page, width, false) {
				if row.Text == "" {
					continue
				}
				if got := displayColumns(row.Text); got > width {
					t.Fatalf("row %d is %d columns at width %d: %q", i, got, width, row.Text)
				}
			}
		})
	}
}

func TestMenuActionsUseLightKeyAccentWithoutRowCards(t *testing.T) {
	var out bytes.Buffer
	page := menuPage{Sections: []menuSection{{Rows: []menuRow{
		{Text: "1  Nodes", Tone: menuToneAction},
		{Text: "D  Doctor", Tone: menuToneAction},
	}}}}
	renderMenuPage(&out, menuTerminalCaps{Columns: 80, Rows: 24, Color: true}, page)
	text := out.String()
	for _, want := range []string{
		"  \x1b[36m1\x1b[0m  Nodes",
		"  \x1b[36mD\x1b[0m  Doctor",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("number/letter key accent missing %q in %q", want, text)
		}
	}
	if strings.Contains(text, "\x1b[48;5;238;36m") {
		t.Fatalf("ordinary menu action became a separate card: %q", text)
	}
	for _, caps := range []menuTerminalCaps{{Columns: 80, Rows: 24}, {Columns: 80, Rows: 24, ASCII: true}} {
		var plain bytes.Buffer
		renderMenuPage(&plain, caps, page)
		plainText := plain.String()
		if strings.Contains(plainText, "\x1b[") || !strings.Contains(plainText, "1  Nodes") || !strings.Contains(plainText, "D  Doctor") {
			t.Fatalf("plain/ASCII mode changed action text or emitted ANSI: %q", plainText)
		}
	}
}

func TestMenuASCIIDecimalDigitsOnlyNormalizesCompleteNumbers(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"0", "0"}, {"۰", "0"}, {"۰۱۲۳", "0123"}, {"٠١٢٣", "0123"},
		{"18445", "18445"}, {"１２", "12"}, {"0 extra", "0 extra"},
		{"user۰", "user۰"}, {"", ""},
	} {
		if got := menuASCIIDecimalDigits(tc.input); got != tc.want {
			t.Errorf("menuASCIIDecimalDigits(%q)=%q, want %q", tc.input, got, tc.want)
		}
	}
	if n, err := menuAtoi("۱۸۴۴۵"); err != nil || n != 18445 {
		t.Fatalf("menuAtoi Persian digits = %d, %v; want 18445", n, err)
	}
	if _, err := menuAtoi("12junk"); err == nil {
		t.Fatal("menuAtoi accepted a trailing non-numeric suffix")
	}
}

func TestWrapMenuDescriptionKeepsStatusMarkerWithFirstWord(t *testing.T) {
	lines := wrapMenuDescription("! Service state was not confirmed; open Runtime and diagnostics.", 24)
	if len(lines) < 2 {
		t.Fatalf("expected wrapping at 24 columns: %#v", lines)
	}
	for _, line := range lines {
		if strings.TrimSpace(line) == "!" || strings.TrimSpace(line) == "✓" {
			t.Fatalf("status marker was isolated in %#v", lines)
		}
	}
}

func TestMenuSummaryPairCompactsOnlyWhenItFits(t *testing.T) {
	left, right := menuRow{Text: "Xray: active"}, menuRow{Text: "Nginx: not applicable"}
	if got := menuSummaryPair(left, right, 80); len(got) != 1 || !strings.Contains(got[0].Text, "Xray: active  ·  Nginx: not applicable") {
		t.Fatalf("wide summary pair was not compacted: %+v", got)
	}
	long := menuSummaryPair(menuRow{Text: strings.Repeat("x", 48)}, menuRow{Text: strings.Repeat("y", 32)}, 80)
	if len(long) != 2 {
		t.Fatalf("summary pair overflowed instead of falling back to separate cards: %+v", long)
	}
}

func TestPublicPortCommittedResultDoesNotClaimConnectivity(t *testing.T) {
	var out bytes.Buffer
	opts := Options{In: strings.NewReader(""), Out: &out}
	menuRenderPublicPortResult(opts, config{lang: "en"}, "443", "8443", "COMMITTED")
	text := out.String()
	// A committed config without a probe verdict is a partial result: the page
	// must say the client request was not verified and must not claim it passed.
	if !strings.Contains(text, i18n.T("en", "menu.port.result.partialTitle")) {
		t.Fatalf("committed config result omitted the unverified business state: %q", text)
	}
	if strings.Contains(text, i18n.T("en", "menu.port.result.clientOK")) {
		t.Fatalf("committed config result claimed a verified client request: %q", text)
	}
	if strings.Count(text, i18n.T("en", "menu.result.verify.config")) != 0 {
		t.Fatalf("partial result repeated the title's committed state: %q", text)
	}
	if !strings.Contains(text, i18n.T("en", "menu.port.result.partialNext")) {
		t.Fatalf("partial result lost the concrete service/data-plane check guidance: %q", text)
	}
	if !strings.Contains(text, i18n.T("en", "menu.port.result.probeMissing")) || !strings.Contains(text, i18n.T("en", "menu.port.result.runDiagnostics")) {
		t.Fatalf("partial result lost probe reason or diagnostic next step: %q", text)
	}
	if strings.Contains(text, "ShareURI") || strings.Contains(text, "OldShareURI") {
		t.Fatalf("public-port result exposed URI fields: %q", text)
	}
}

func TestDetectMenuTerminalCapsRejectsDevNullAndUsesNonTTYDimensions(t *testing.T) {
	t.Setenv("COLUMNS", "40")
	t.Setenv("LINES", "32")
	t.Setenv("TERM", "xterm-256color")
	input, err := os.OpenFile(os.DevNull, os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	output, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	caps := detectMenuTerminalCaps(input, output)
	if caps.TTY || caps.Color {
		t.Fatalf("/dev/null was misidentified as an interactive terminal: %+v", caps)
	}
	if caps.Columns != 40 || caps.Rows != 32 {
		t.Fatalf("non-TTY test dimensions = %dx%d, want 40x32", caps.Columns, caps.Rows)
	}
}

func stripTestANSI(value string) string {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] == 0x1b && i+1 < len(value) && value[i+1] == '[' {
			j := i + 2
			for j < len(value) && !(value[j] >= 'A' && value[j] <= 'Z' || value[j] >= 'a' && value[j] <= 'z') {
				j++
			}
			if j < len(value) {
				i = j
				continue
			}
		}
		b.WriteByte(value[i])
	}
	return b.String()
}

func TestMenuWrapKeepsClosingPunctuationWithPreviousWord(t *testing.T) {
	lines := wrapMenuDescription("compteurs depuis le démarrage de Xray ; les débits", 36)
	if len(lines) < 2 {
		t.Fatalf("expected a narrow wrap: %#v", lines)
	}
	for _, line := range lines[1:] {
		trimmed := strings.TrimSpace(line)
		first, _ := utf8.DecodeRuneInString(trimmed)
		if trimmed == "" || strings.ContainsRune(";,.:!?)]}", first) {
			t.Fatalf("closing punctuation began a continuation line: %#v", lines)
		}
	}
	joined := strings.Join(lines, " ")
	if !strings.Contains(joined, "Xray ;") {
		t.Fatalf("punctuation attachment changed source wording: %#v", lines)
	}
}

func TestWrappedASCIICardKeepsTerminalOnlyGlyph(t *testing.T) {
	page := menuPage{Summary: []menuRow{{
		Text:      "○ No managed proxy service is installed",
		ASCIIText: "[ ] No managed proxy service is installed",
		Tone:      menuToneWarning,
		Wrap:      true,
		Card:      true,
	}}}
	var out bytes.Buffer
	renderMenuPage(&out, menuTerminalCaps{Columns: 40, Rows: 24, ASCII: true}, page)
	text := out.String()
	if strings.Contains(text, "○") {
		t.Fatalf("ASCII wrap kept the Unicode status glyph: %q", text)
	}
	if !strings.Contains(text, "[ ]") {
		t.Fatalf("ASCII wrap lost the terminal-only alternative: %q", text)
	}
}

func TestActionAndShortcutRowsFitTerminalWidth(t *testing.T) {
	for _, columns := range []int{40, 80} {
		caps := menuTerminalCaps{Columns: columns, Rows: 24, Color: true}
		page := menuPage{
			Title: "Меню",
			Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
				{Text: "3  Резервное копирование и восстановление", Tone: menuToneAction},
			}}},
			Footer: menuShortcutRows("ru", caps, "0", "menu.back"),
		}
		var out bytes.Buffer
		renderMenuPage(&out, caps, page)
		plain := stripTestANSI(out.String())
		for _, line := range strings.Split(plain, "\n") {
			if got := displayColumns(line); got > columns {
				t.Fatalf("%d-column layout overflowed to %d: %q", columns, got, line)
			}
		}
		if !strings.Contains(plain, "восстановление") {
			t.Fatalf("%d-column action wrapping lost the label: %q", columns, plain)
		}
	}
}
