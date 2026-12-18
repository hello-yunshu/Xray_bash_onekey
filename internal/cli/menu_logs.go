package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/deploy"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

const (
	menuLogSnapshotLimit  = 200
	menuLogMaxRecordBytes = 1024 * 1024
)

var (
	menuLogsShow            = deploy.ShowLog
	menuLogsFollowLimit     = 5 * time.Minute
	menuLogTerminalSequence = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-_])|\x9b[0-?]*[ -/]*[@-~]`)
)

type menuLogSnapshot struct {
	kind    string
	lines   []string
	missing bool
	err     error
}

type menuLogPageRange struct {
	start       int
	end         int
	rows        []string
	recordStart int
	recordEnd   int
}

type menuLogChunk struct {
	text   string
	record int
}

type menuLogInput struct {
	line string
	ok   bool
}

var (
	menuLogsCleanDispatch  = menuDispatchJSONErr
	menuLogsRotateDispatch = menuDispatchJSONErr
)

func menuLogsRotateTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	choice := menuShowResult(ctx, scanner, opts, cfg, menuPage{
		Title:      i18n.T(cfg.lang, "menu.action.logsRotate"),
		Breadcrumb: i18n.T(cfg.lang, "menu.ia.logsTraffic"),
		Summary:    []menuRow{{Text: i18n.T(cfg.lang, "menu.logs.rotate.choose"), Tone: menuToneMuted, Wrap: true, Card: true}},
	}, []menuResultOption{
		{Key: "1", LabelKey: "menu.logs.rotate.enable"},
		{Key: "2", LabelKey: "menu.logs.rotate.disable"},
	}, "menu.cancel")
	mode := ""
	switch choice {
	case "1":
		mode = "enable"
	case "2":
		mode = "disable"
	default:
		return
	}
	confirmed := menuConfirmPage(ctx, scanner, opts, cfg, menuPage{
		Title:      i18n.T(cfg.lang, "menu.action.logsRotate"),
		Breadcrumb: i18n.T(cfg.lang, "menu.ia.logsTraffic"),
		Summary: []menuRow{
			{Text: menuLogsRotateImpact(cfg.lang, mode), Tone: menuToneWarning, Wrap: true, Card: true},
			{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Wrap: true, Card: true},
		},
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
			{Text: "1  " + i18n.T(cfg.lang, "menu.confirm.yes"), Tone: menuToneAction},
			{Text: "0  " + i18n.T(cfg.lang, "menu.cancel"), Tone: menuToneShortcut},
		}}},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	})
	if !confirmed || ctx.Err() != nil {
		menuRenderCancelled(opts, cfg)
		return
	}
	args := []string{"logs", "rotate", mode, "--json"}
	if cfg.root != "/" || host.InContainer() {
		args = append(args, "--container")
	}
	code, raw, errRaw := menuLogsRotateDispatch(ctx, opts, cfg, "xray", args)
	var report deploy.RotationReport
	reportErr := json.Unmarshal(raw, &report)
	if code != 0 || reportErr != nil {
		rows := []menuRow{{Text: i18n.T(cfg.lang, "menu.logs.rotate.failed"), Tone: menuToneError, Wrap: true, Card: true}}
		if code != 0 && reportErr == nil && report.Partial {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.logs.rotate.failedPartial"), Tone: menuToneWarning, Wrap: true, Card: true})
			if mode == "disable" {
				rows = append(rows, menuLocalizedCountRow(cfg.lang, "menu.logs.rotate.removedCount", len(report.Removed)))
			}
			rows = append(rows, menuLogsRotateTimerRow(cfg.lang, report, mode == "disable"))
		}
		if detail := menuFirstLine(menuLogDisplayText(string(errRaw))); detail != "" {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.doctor.detail", detail), Tone: menuToneMuted, Wrap: true, Card: true})
			if strings.Contains(strings.ToLower(detail), "logrotate is not installed") {
				rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.logs.rotate.installHint"), Tone: menuToneWarning, Wrap: true, Card: true})
			}
		}
		menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.action.logsRotate"), Summary: rows}, nil, "menu.back")
		return
	}
	rows := []menuRow{}
	if mode == "enable" {
		if !report.Enabled {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.logs.rotate.unverified"), Tone: menuToneWarning, Wrap: true, Card: true})
		} else {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.logs.rotate.enabled"), Tone: menuToneSuccess, Wrap: true, Card: true})
		}
		rows = append(rows, menuLogsRotateTimerRow(cfg.lang, report, false))
	} else {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.logs.rotate.disabled"), Tone: menuToneSuccess, Wrap: true, Card: true})
		rows = append(rows, menuLocalizedCountRow(cfg.lang, "menu.logs.rotate.removedCount", len(report.Removed)))
		if report.TimerActive {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.logs.rotate.timerKept"), Tone: menuToneMuted, Wrap: true, Card: true})
		} else {
			rows = append(rows, menuLogsRotateTimerRow(cfg.lang, report, true))
		}
	}
	for _, warning := range report.Warnings {
		if detail := menuFirstLine(menuLogDisplayText(warning)); detail != "" {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.doctor.detail", detail), Tone: menuToneWarning, Wrap: true, Card: true})
		}
	}
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.action.logsRotate"), Summary: rows}, nil, "menu.back")
}

func menuLogsRotateTimerRow(lang string, report deploy.RotationReport, disable bool) menuRow {
	key := "menu.logs.rotate.timerUnknown"
	tone := menuToneWarning
	switch {
	case report.TimerActive && disable:
		key = "menu.logs.rotate.timerKept"
		tone = menuToneMuted
	case report.TimerActive:
		key = "menu.logs.rotate.timerActive"
		tone = menuToneMuted
	case report.TimerStateKnown:
		key = "menu.logs.rotate.timerUntouched"
	}
	return menuRow{Text: i18n.T(lang, key), Tone: tone, Wrap: true, Card: true}
}

func menuLogsRotateImpact(lang, mode string) string {
	if mode == "disable" {
		return i18n.T(lang, "menu.logs.rotate.disable.impact")
	}
	return i18n.T(lang, "menu.logs.rotate.enable.impact")
}

func menuLogsCleanTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	page := menuPage{
		Title:      i18n.T(cfg.lang, "menu.action.logsClean"),
		Breadcrumb: i18n.T(cfg.lang, "menu.ia.logsTraffic"),
		Summary: []menuRow{
			{Text: i18n.T(cfg.lang, "menu.logs.clean.impact"), Tone: menuToneWarning, Wrap: true, Card: true},
			{Text: i18n.T(cfg.lang, "menu.logs.clean.scope"), Tone: menuToneMuted, Wrap: true, Card: true},
			{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Wrap: true, Card: true},
		},
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
			{Text: "1  " + i18n.T(cfg.lang, "menu.logs.clean.confirm"), Tone: menuToneAction},
			{Text: "0  " + i18n.T(cfg.lang, "menu.cancel"), Tone: menuToneShortcut},
		}}},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	if !menuConfirmPage(ctx, scanner, opts, cfg, page) || ctx.Err() != nil {
		menuRenderCancelled(opts, cfg)
		return
	}
	args := []string{"logs", "clean", "--yes", "--json"}
	if cfg.root != "/" || host.InContainer() {
		args = append(args, "--container")
	}
	code, raw, errRaw := menuLogsCleanDispatch(ctx, opts, cfg, "xray", args)
	var report deploy.LogsReport
	parseErr := json.Unmarshal(raw, &report)
	if code != 0 || parseErr != nil {
		rows := []menuRow{{Text: i18n.T(cfg.lang, "menu.logs.clean.failed"), Tone: menuToneError, Wrap: true, Card: true}}
		if detail := menuFirstLine(menuLogDisplayText(string(errRaw))); detail != "" {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.doctor.detail", detail), Tone: menuToneMuted, Wrap: true, Card: true})
		}
		menuShowResult(ctx, scanner, opts, cfg, menuPage{
			Title: i18n.T(cfg.lang, "menu.action.logsClean"), Summary: rows,
		}, nil, "menu.back")
		return
	}
	tone := menuToneSuccess
	titleText := i18n.T(cfg.lang, "menu.logs.clean.done")
	if len(report.Failed) > 0 {
		tone = menuToneWarning
		titleText = i18n.T(cfg.lang, "menu.logs.clean.partial", len(report.Failed))
	}
	rows := []menuRow{
		{Text: titleText, Tone: tone, Wrap: true, Card: true},
		menuLocalizedCountRow(cfg.lang, "menu.logs.clean.summary", len(report.Truncated), report.Freed, len(report.Failed)),
		{Text: i18n.T(cfg.lang, "menu.logs.clean.noRestart"), Tone: menuToneMuted, Wrap: true, Card: true},
	}
	for _, failure := range report.Failed {
		detail := menuFirstLine(menuLogDisplayText(failure.Path + ": " + failure.Error))
		if detail != "" {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.doctor.detail", detail), Tone: menuToneWarning, Wrap: true, Card: true})
		}
	}
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.action.logsClean"), Summary: rows}, nil, "menu.back")
}

func menuLogsTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, follow bool) {
	cfg = menuSessionConfig(cfg)
	titleKey := "menu.action.logs"
	if follow {
		titleKey = "menu.action.logsFollow"
	}
	choice := menuShowResult(ctx, scanner, opts, cfg, menuPage{
		Title:      i18n.T(cfg.lang, titleKey),
		Breadcrumb: i18n.T(cfg.lang, "menu.ia.logsTraffic"),
		Summary: []menuRow{{
			Text: i18n.T(cfg.lang, "menu.logs.choose"), Tone: menuToneMuted, Wrap: true, Card: true,
		}},
	}, []menuResultOption{
		{Key: "1", LabelKey: "menu.logs.access"},
		{Key: "2", LabelKey: "menu.logs.error"},
	}, "menu.back")
	if choice != "1" && choice != "2" || ctx.Err() != nil {
		return
	}
	kind := "access"
	if choice == "2" {
		kind = "error"
	}
	if follow {
		menuLogsFollow(ctx, scanner, opts, cfg, kind, titleKey)
		return
	}
	menuLogsSnapshot(ctx, scanner, opts, cfg, kind, titleKey)
}

func menuLogsLoad(ctx context.Context, cfg config, kind string) menuLogSnapshot {
	var raw bytes.Buffer
	err := menuLogsShow(ctx, cfg.root, kind, menuLogSnapshotLimit, false, &raw)
	if ctx.Err() != nil {
		return menuLogSnapshot{kind: kind, err: ctx.Err()}
	}
	snapshot := menuLogSnapshot{kind: kind, err: err}
	if err != nil {
		snapshot.missing = errors.Is(err, os.ErrNotExist)
		return snapshot
	}
	text := menuLogDisplayText(raw.String())
	if text != "" {
		text = strings.TrimSuffix(text, "\n")
		snapshot.lines = strings.Split(text, "\n")
	}
	return snapshot
}

func menuLogDisplayText(value string) string {
	value = menuLogTerminalSequence.ReplaceAllString(value, "")
	value = host.RedactDiagnostic(value)
	return sanitizeMenuText(value)
}

func menuLogsSnapshot(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, kind, titleKey string) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	snapshot := menuLogsLoad(ctx, cfg, kind)
	pageIndex := 0
	rendered := false
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		pages := menuLogPaginate(cfg.lang, caps, snapshot)
		if len(pages) == 0 {
			pages = []menuLogPageRange{{}}
		}
		pageIndex = min(max(pageIndex, 0), len(pages)-1)
		if !rendered {
			frame := menuLogsSnapshotPage(cfg, caps, snapshot, pages, pageIndex, titleKey)
			renderTerminalMenuPage(opts.Out, caps, frame)
			rendered = true
		}
		writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.prompt"))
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
				rendered = false
			}
		case strings.EqualFold(choice, "p") || strings.EqualFold(choice, "prev"):
			if pageIndex > 0 {
				pageIndex--
				rendered = false
			}
		case strings.EqualFold(choice, "r"):
			snapshot = menuLogsLoad(ctx, cfg, kind)
			pageIndex = 0
			rendered = false
		default:
			if next, handled := menuTaskNavKeys(ctx, scanner, opts, cfg, choice, func() menuPage {
				return menuPage{Title: i18n.T(cfg.lang, titleKey), Summary: []menuRow{menuHelpNote(cfg.lang, "menu.logs.filtered")}}
			}); handled {
				cfg = next
				rendered = false
				continue
			}
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
		}
	}
}

func menuLogsSnapshotPage(cfg config, caps menuTerminalCaps, snapshot menuLogSnapshot, pages []menuLogPageRange, index int, titleKey string) menuPage {
	pageRange := pages[index]
	kindKey := "menu.logs.access"
	if snapshot.kind == "error" {
		kindKey = "menu.logs.error"
	}
	summary := []menuRow{{
		Text: i18n.T(cfg.lang, "menu.logs.scope", i18n.T(cfg.lang, kindKey), menuLogSnapshotLimit),
		Tone: menuToneMuted, Wrap: true, Card: true,
	}}
	logRows := []menuRow{}
	switch {
	case snapshot.err != nil:
		messageKey := "menu.logs.readFailed"
		tone := menuToneError
		if snapshot.missing {
			messageKey = "menu.logs.missing"
			tone = menuToneWarning
		}
		summary = append(summary, menuRow{Text: i18n.T(cfg.lang, messageKey), Tone: tone, Wrap: true, Card: true})
		if detail := menuFirstLine(host.RedactDiagnostic(snapshot.err.Error())); detail != "" && !snapshot.missing {
			summary = append(summary, menuRow{Text: i18n.T(cfg.lang, "menu.doctor.detail", detail), Tone: menuToneMuted, Wrap: true, Card: true})
		}
	case len(snapshot.lines) == 0:
		summary = append(summary, menuRow{Text: i18n.T(cfg.lang, "menu.logs.empty"), Tone: menuToneMuted, Wrap: true, Card: true})
	default:
		recordStart, recordEnd := pageRange.recordStart, pageRange.recordEnd
		if recordEnd == 0 {
			recordStart, recordEnd = pageRange.start, pageRange.end
		}
		summary = append(summary, menuRow{
			Text: i18n.T(cfg.lang, "menu.logs.range", recordStart+1, recordEnd, len(snapshot.lines)),
			Tone: menuToneMuted, Wrap: true, Card: true,
		})
		lines := pageRange.rows
		if lines == nil {
			lines = snapshot.lines[pageRange.start:pageRange.end]
		}
		for _, line := range lines {
			logRows = append(logRows, menuRow{Text: line})
		}
	}
	actions := []menuRow{}
	if index+1 < len(pages) {
		actions = append(actions, menuRow{Text: "N  " + i18n.T(cfg.lang, "menu.logs.next"), Tone: menuToneAction})
	}
	if index > 0 {
		actions = append(actions, menuRow{Text: "P  " + i18n.T(cfg.lang, "menu.logs.previous"), Tone: menuToneAction})
	}
	actions = append(actions, menuRow{Text: "R  " + i18n.T(cfg.lang, "menu.logs.refresh"), Tone: menuToneAction})
	page := menuPage{
		Title:          i18n.T(cfg.lang, titleKey),
		Breadcrumb:     i18n.T(cfg.lang, "menu.ia.logsTraffic"),
		Summary:        summary,
		Footer:         menuShortcutRows(cfg.lang, caps, "0", "menu.back"),
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	if len(logRows) > 0 {
		page.Sections = append(page.Sections, menuSection{SeparatorBefore: true, Rows: logRows})
	}
	page.Sections = append(page.Sections, menuSection{SeparatorBefore: true, Rows: actions})
	return page
}

// menuLogPaginate packs display-safe chunks into frames. Short records stay
// whole; an oversized machine record is split only for display into adjacent
// chunks, never shortened. Every chunk keeps its original leading indentation
// and is narrower than the renderer's gutter so no implicit fold is needed.
func menuLogPaginate(lang string, caps menuTerminalCaps, snapshot menuLogSnapshot) []menuLogPageRange {
	if len(snapshot.lines) == 0 {
		return []menuLogPageRange{{}}
	}
	width := max(8, caps.Columns-6)
	chunks := make([]menuLogChunk, 0, len(snapshot.lines))
	for i, line := range snapshot.lines {
		parts := menuLogSplitDisplayRecord(line, width)
		for _, part := range parts {
			chunks = append(chunks, menuLogChunk{text: part, record: i})
		}
	}
	pages := []menuLogPageRange{}
	for start := 0; start < len(chunks); {
		low, high := start+1, len(chunks)
		best := start + 1
		for low <= high {
			mid := low + (high-low)/2
			selected := chunks[start:mid]
			frameRange := menuLogPageRange{
				start: selected[0].record, end: selected[len(selected)-1].record + 1,
				recordStart: selected[0].record, recordEnd: selected[len(selected)-1].record + 1,
			}
			for _, chunk := range selected {
				frameRange.rows = append(frameRange.rows, chunk.text)
			}
			frame := menuLogsSnapshotPage(config{lang: lang}, caps, snapshot, []menuLogPageRange{frameRange}, 0, "menu.action.logs")
			frame.Sections = append([]menuSection{}, frame.Sections...)
			actions := []menuRow{
				{Text: "N  " + i18n.T(lang, "menu.logs.next"), Tone: menuToneAction},
				{Text: "P  " + i18n.T(lang, "menu.logs.previous"), Tone: menuToneAction},
				{Text: "R  " + i18n.T(lang, "menu.logs.refresh"), Tone: menuToneAction},
			}
			frame.Sections[len(frame.Sections)-1].Rows = actions
			frame.Prompt = i18n.T(lang, "menu.prompt")
			if menuLogPageHeight(frame, caps) <= caps.Rows {
				best = mid
				low = mid + 1
			} else {
				high = mid - 1
			}
		}
		selected := chunks[start:best]
		pageRange := menuLogPageRange{
			start: selected[0].record, end: selected[len(selected)-1].record + 1,
			recordStart: selected[0].record, recordEnd: selected[len(selected)-1].record + 1,
		}
		for _, chunk := range selected {
			pageRange.rows = append(pageRange.rows, chunk.text)
		}
		pages = append(pages, pageRange)
		start = best
	}
	return pages
}

func menuLogSplitDisplayRecord(line string, width int) []string {
	if width < 8 || displayColumns(line) <= width {
		return []string{line}
	}
	indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
	body := strings.TrimLeft(line, " \t")
	if body == "" {
		return []string{line}
	}
	firstWidth := max(1, width-displayColumns(indent))
	laterWidth := width
	parts := []string{}
	for len(body) > 0 {
		limit := laterWidth
		if len(parts) == 0 {
			limit = firstWidth
		}
		end := menuLogRuneCut(body, limit)
		if end == 0 {
			end = len([]rune(body[:min(len(body), 4)]))
		}
		prefix := ""
		if len(parts) == 0 {
			prefix = indent
		}
		part := body[:end]
		parts = append(parts, prefix+part)
		body = body[end:]
	}
	return parts
}

func menuLogRuneCut(value string, width int) int {
	used, end := 0, 0
	for _, r := range value {
		w := 1
		if isWideRune(r) {
			w = 2
		}
		if end > 0 && used+w > width {
			break
		}
		if used+w > width {
			break
		}
		used += w
		end += len(string(r))
	}
	return end
}

func menuLogPageHeight(page menuPage, caps menuTerminalCaps) int {
	rows := pageRowsForCaps(page, caps, false)
	width := max(20, caps.Columns)
	height := 0
	for _, row := range rows {
		text := row.Text
		if text == "" {
			height++
			continue
		}
		height += max(1, (displayColumns(text)+width-1)/width)
	}
	return height
}

type menuLogLineWriter struct {
	out     io.Writer
	pending strings.Builder
}

func (w *menuLogLineWriter) Write(p []byte) (int, error) {
	_, _ = w.pending.Write(p)
	value := w.pending.String()
	w.pending.Reset()
	if index := strings.LastIndex(value, "\n"); index >= 0 {
		complete := value[:index+1]
		remainder := value[index+1:]
		if len(remainder) > menuLogMaxRecordBytes {
			return 0, errors.New("log record exceeds 1 MiB without a newline")
		}
		w.pending.WriteString(remainder)
		_, err := io.WriteString(w.out, menuLogDisplayText(complete))
		return len(p), err
	}
	if len(value) > menuLogMaxRecordBytes {
		return 0, errors.New("log record exceeds 1 MiB without a newline")
	}
	w.pending.WriteString(value)
	return len(p), nil
}

func (w *menuLogLineWriter) Flush() {
	if w.pending.Len() > 0 {
		_, _ = io.WriteString(w.out, menuLogDisplayText(w.pending.String()))
		w.pending.Reset()
	}
}

type menuLogLockedWriter struct {
	mu  *sync.Mutex
	out io.Writer
}

func (w menuLogLockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.out.Write(p)
}

func menuLogsFollow(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, kind, titleKey string) {
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	var outputMu sync.Mutex
	opts.Out = menuLogLockedWriter{mu: &outputMu, out: opts.Out}
	opts.Err = menuLogLockedWriter{mu: &outputMu, out: opts.Err}
	kindKey := "menu.logs.access"
	if kind == "error" {
		kindKey = "menu.logs.error"
	}
	renderTerminalMenuPage(opts.Out, caps, menuPage{
		Title:      i18n.T(cfg.lang, titleKey),
		Breadcrumb: i18n.T(cfg.lang, "menu.ia.logsTraffic"),
		Summary: []menuRow{
			{Text: i18n.T(cfg.lang, "menu.logs.scope", i18n.T(cfg.lang, kindKey), 20), Tone: menuToneMuted, Wrap: true, Card: true},
			{Text: i18n.T(cfg.lang, "menu.logs.followHint"), Tone: menuToneWarning, Wrap: true, Card: true},
		},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	})
	fmt.Fprintln(opts.Out)

	followCtx, cancel := context.WithTimeout(ctx, menuLogsFollowLimit)
	defer cancel()
	writer := &menuLogLineWriter{out: opts.Out}
	showDone := make(chan error, 1)
	go func() {
		err := menuLogsShow(followCtx, cfg.root, kind, 20, true, writer)
		writer.Flush()
		showDone <- err
	}()
	inputCh := make(chan menuLogInput, 1)
	readPending := true
	readInput := func() {
		readPending = true
		go func() {
			line, ok := menuReadLine(ctx, scanner, opts, caps)
			inputCh <- menuLogInput{line: line, ok: ok}
		}()
	}

	limitReached := false
	var showErr error
	stopped := false
	readInput()
	for !stopped && ctx.Err() == nil {
		select {
		case input := <-inputCh:
			readPending = false
			if !input.ok {
				cancel()
				<-showDone
				return
			}
			if strings.TrimSpace(input.line) == "0" {
				cancel()
				showErr = <-showDone
				stopped = true
				continue
			}
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
			writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.prompt"))
			readInput()
		case <-followCtx.Done():
			limitReached = ctx.Err() == nil && errors.Is(followCtx.Err(), context.DeadlineExceeded)
			cancel()
			showErr = <-showDone
			stopped = true
		case err := <-showDone:
			// The core ended early. The pending one-shot scanner read remains
			// owned by this function and is reused by the result page.
			showErr = err
			stopped = true
		case <-ctx.Done():
			cancel()
			<-showDone
			return
		}
	}
	if ctx.Err() != nil {
		return
	}

	messageKey := "menu.logs.followStopped"
	tone := menuToneMuted
	if limitReached {
		messageKey = "menu.logs.followLimit"
		tone = menuToneWarning
	} else if showErr != nil && !errors.Is(showErr, context.Canceled) {
		messageKey = "menu.logs.followFailed"
		tone = menuToneError
	}
	rendered := false
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		if !rendered {
			rows := []menuRow{{Text: i18n.T(cfg.lang, messageKey), Tone: tone, Wrap: true, Card: true}}
			if messageKey == "menu.logs.followFailed" {
				rows = append(rows, menuRow{Text: "2  " + i18n.T(cfg.lang, "menu.result.details"), Tone: menuToneAction})
			}
			renderTerminalMenuPage(opts.Out, caps, menuPage{
				Title:          i18n.T(cfg.lang, titleKey),
				Breadcrumb:     i18n.T(cfg.lang, "menu.ia.logsTraffic"),
				Summary:        rows,
				Footer:         menuResultPagerNavFooter(cfg.lang, "menu.back", 0, 1, caps),
				OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
				Prompt:         i18n.T(cfg.lang, "menu.prompt"),
			})
			rendered = true
		} else {
			writeMenuPrompt(opts.Out, caps, i18n.T(cfg.lang, "menu.prompt"))
		}
		if !readPending {
			readInput()
		}
		var input menuLogInput
		select {
		case input = <-inputCh:
		case <-ctx.Done():
			return
		}
		readPending = false
		if !input.ok || strings.TrimSpace(input.line) == "0" {
			return
		}
		choice := strings.TrimSpace(input.line)
		if choice == "2" && messageKey == "menu.logs.followFailed" {
			cfg = menuDetailPageRows(ctx, scanner, opts, cfg, "menu.result.details", "menu.back", func(c config) []menuRow {
				detail := menuFirstLine(host.RedactDiagnostic(showErrString(showErr)))
				if detail == "" {
					detail = i18n.T(c.lang, "menu.unavailable")
				}
				return []menuRow{{Text: i18n.T(c.lang, "menu.doctor.detail", detail), Tone: menuToneMuted, Wrap: true, Card: true}}
			})
			rendered = false
			continue
		}
		if next, handled := menuTaskNavKeys(ctx, scanner, opts, cfg, choice, nil); handled {
			cfg = next
			rendered = false
			continue
		}
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.invalid"))
	}
}

func showErrString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
