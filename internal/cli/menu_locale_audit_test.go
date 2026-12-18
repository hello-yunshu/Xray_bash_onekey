package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

const menuLocaleAuditKind = "typed-result-display-fixture-not-transaction-evidence"

type menuLocaleAuditRecord struct {
	Lang        string   `json:"lang"`
	Size        string   `json:"size"`
	State       string   `json:"state"`
	File        string   `json:"file"`
	Files       []string `json:"files"`
	PageCount   int      `json:"pageCount"`
	RowsWritten int      `json:"rowsWritten"`
	NeedsScroll bool     `json:"needsScroll"`
}

type menuLocaleAuditRecords struct {
	Kind      string                  `json:"kind"`
	Candidate string                  `json:"candidate"`
	Records   []menuLocaleAuditRecord `json:"records"`
}

// TestAuditLocaleResultMatrix is intentionally opt-in: the default test run
// neither writes audit artifacts nor treats typed display states as business
// transaction evidence.
func TestAuditLocaleResultMatrix(t *testing.T) {
	auditDir := os.Getenv("IDLELEO_LOCALE_AUDIT_DIR")
	if auditDir == "" {
		t.Skip("set IDLELEO_LOCALE_AUDIT_DIR to export the locale result matrix")
	}

	states := []struct {
		name   string
		result menuPortResult
	}{
		{name: "ok", result: menuPortResult{oldPort: "8443", newPort: "18445", state: "COMMITTED", committed: true, clientOK: true}},
		{name: "partial", result: menuPortResult{oldPort: "18087", newPort: "18088", state: "COMMITTED", committed: true}},
		{name: "rolled-back", result: menuPortResult{
			oldPort: "8443", newPort: "18445", state: "ROLLED_BACK", failurePoint: "reality-handshake",
			probe: "failed: timeout", rollback: "ok: old client responds", rollbackOK: true,
		}},
	}
	sizes := []struct {
		columns int
		rows    int
	}{
		{columns: 40, rows: 24},
		{columns: 80, rows: 24},
		{columns: 120, rows: 24},
		{columns: 40, rows: 40},
		{columns: 80, rows: 40},
		{columns: 120, rows: 40},
	}
	languages := []string{"zh", "en", "fr", "fa", "ru", "ko"}

	if err := os.MkdirAll(auditDir, 0o755); err != nil {
		t.Fatalf("create locale audit directory %q: %v", auditDir, err)
	}
	// Result pages inspect service readiness. Keep those read-only inspections
	// inside an empty temporary installation root rather than the host root or
	// the directory receiving audit artifacts.
	fixtureRoot := t.TempDir()
	records := make([]menuLocaleAuditRecord, 0, len(languages)*len(states)*len(sizes))

	for _, lang := range languages {
		for _, size := range sizes {
			for _, state := range states {
				caseName := fmt.Sprintf("%s-%dx%d-result-%s", lang, size.columns, size.rows, state.name)
				t.Run(caseName, func(t *testing.T) {
					cfg := config{lang: lang, root: fixtureRoot}
					page, options, _ := menuPublicPortResultPageWidth(context.Background(), cfg, state.result, size.columns)
					page = menuResultPage(cfg, page, options)
					// The interactive result loop reserves the final terminal row
					// for its own input handling before constructing the page.
					caps := menuTerminalCaps{Columns: size.columns, Rows: size.rows - 1}
					build := func(summary []menuRow, index, count int) menuPage {
						p := page
						p.Summary = menuResultWithPageStatus(lang, summary, index, count)
						p.Footer = menuResultPagerFooter(lang, "menu.port.result.return", index, count, caps)
						p.Prompt = i18n.T(lang, "menu.prompt")
						if count > 1 {
							p.OverflowNotice = ""
						}
						return p
					}

					pages := menuPaginateResultRowsWithOptions(page.Summary, caps, build, true)
					if len(pages) == 0 {
						t.Fatal("no result pages")
					}
					record := menuLocaleAuditRecord{
						Lang: lang, Size: fmt.Sprintf("%dx%d", size.columns, size.rows), State: state.name,
						PageCount: len(pages), Files: []string{},
					}
					for pageIndex, rows := range pages {
						current := build(rows, pageIndex, len(pages))
						if rendered := pageRowsForCaps(current, caps, false); len(rendered) > caps.Rows {
							t.Fatalf("page %d has %d rows > %d:\n%s", pageIndex+1, len(rendered), caps.Rows, menuRowsText(current.Summary))
						}

						var out bytes.Buffer
						info := renderTerminalMenuPage(&out, caps, current)
						if strings.Contains(out.String(), "menu.") {
							t.Fatalf("unresolved i18n key on page %d:\n%s", pageIndex+1, out.String())
						}

						fileName := caseName + fmt.Sprintf("-page%d.raw.log", pageIndex+1)
						if err := os.WriteFile(filepath.Join(auditDir, fileName), out.Bytes(), 0o644); err != nil {
							t.Fatalf("write %s: %v", fileName, err)
						}
						record.Files = append(record.Files, fileName)
						if pageIndex == 0 {
							record.File = fileName
							record.RowsWritten = info.RowsWritten
							record.NeedsScroll = info.NeedsScroll
						}
					}
					records = append(records, record)
				})
			}
		}
	}

	if len(records) != 108 {
		t.Fatalf("exported %d result pages, want 108", len(records))
	}
	manifest := menuLocaleAuditRecords{
		Kind:      menuLocaleAuditKind,
		Candidate: os.Getenv("IDLELEO_LOCALE_AUDIT_CANDIDATE"),
		Records:   records,
	}
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatalf("encode locale audit records: %v", err)
	}
	encoded = append(encoded, '\n')
	if err := os.WriteFile(filepath.Join(auditDir, "records.json"), encoded, 0o644); err != nil {
		t.Fatalf("write records.json: %v", err)
	}
}
