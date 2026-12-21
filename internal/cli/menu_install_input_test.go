package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xrayartifact"
)

func TestMenuInstallPortInputHasTitleDefaultAndLocalRetry(t *testing.T) {
	input := strings.NewReader("not-a-port\n\n")
	var out, errOut bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &errOut}
	port, ok := menuInstallReadPort(t.Context(), bufio.NewScanner(input), opts, config{lang: "en"})
	if !ok || port != 443 {
		t.Fatalf("port=%d ok=%v, want default 443 after local retry", port, ok)
	}
	text := menuComparableText(out.String() + errOut.String())
	for _, want := range []string{
		i18n.T("en", "menu.install.title.proxy"),
		i18n.T("en", "menu.install.portPrompt"),
		"443",
		i18n.T("en", "menu.install.invalidPort"),
	} {
		if !strings.Contains(text, menuComparableText(want)) {
			t.Fatalf("install port page missing %q:\n%s", want, out.String())
		}
	}
}

func TestMenuInstallCompositeTargetsNormalizePersianPorts(t *testing.T) {
	input := strings.NewReader("10.0.0.12:۱۰۴۴۴\n")
	var out bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &out}
	got, ok := menuInstallReadUpstream(t.Context(), bufio.NewScanner(input), opts, config{lang: "fa"})
	if !ok || got != "10.0.0.12:10444" {
		t.Fatalf("upstream=%q ok=%v, want ASCII port", got, ok)
	}

	input = strings.NewReader("10.0.0.13:۱۰۴۴۵\n")
	out.Reset()
	opts = Options{In: input, Out: &out, Err: &out}
	got, ok = menuInstallReadOptionalBackend(t.Context(), bufio.NewScanner(input), opts, config{lang: "fa"}, "menu.install.balance.task")
	if !ok || got != "10.0.0.13:10445" {
		t.Fatalf("backend=%q ok=%v, want ASCII port", got, ok)
	}
}

func TestMenuInstallRealityBalancePrimaryUsesCoreIdentityDefaults(t *testing.T) {
	oldDispatch, oldResolve := menuInstallDispatch, menuInstallArtifactResolver
	defer func() {
		menuInstallDispatch, menuInstallArtifactResolver = oldDispatch, oldResolve
	}()
	var gotCmd string
	var gotArgs []string
	menuInstallArtifactResolver = func(context.Context, Options, config) (xrayartifact.Artifact, error) {
		return xrayartifact.Artifact{Path: "/tmp/test-xray", Version: "test", SHA256: "abc"}, nil
	}
	menuInstallDispatch = func(_ context.Context, _ Options, _ config, cmd string, args []string) (int, []byte, []byte) {
		gotCmd, gotArgs = cmd, append([]string(nil), args...)
		return 0, []byte(`{"mode":"reality-balance","transport":"raw","tls":"Reality","serviceActive":"active","serviceEnabled":"enabled"}`), nil
	}
	root := t.TempDir()
	input := strings.NewReader("4\n8443\nwww.example.com\n10.0.0.12:10444\n1\n0\n")
	var out, errOut bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &errOut, TTY: true}
	cfg := config{lang: "zh", root: root}
	menuInstallProxy(context.Background(), bufio.NewScanner(input), opts, cfg)
	if gotCmd != "xray" || len(gotArgs) == 0 || gotArgs[0] != "install" {
		t.Fatalf("dispatch=%q %v", gotCmd, gotArgs)
	}
	joined := strings.Join(gotArgs, " ")
	for _, want := range []string{"--mode reality-balance", "--role primary", "--transport raw", "--port 8443", "--domain www.example.com", "--backend 10.0.0.12:10444"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in args %v", want, gotArgs)
		}
	}
	for _, forbidden := range []string{"--uuid", "--private-key", "--short-id", "--private-key-file"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("ordinary install wizard exposed identity parameter %s: %v", forbidden, gotArgs)
		}
	}
	text := stripTerminalControls(out.String())
	if !strings.Contains(text, "UUID") || !strings.Contains(text, "不会自动") {
		t.Fatalf("automatic identity/join boundary missing: %q", text)
	}
	if strings.Contains(text, "menu.install.") {
		t.Fatalf("unresolved install catalog key in wizard: %q", text)
	}
}

func TestMenuInstallRealityBalanceOptionalBackendCancelHasNoDispatch(t *testing.T) {
	oldDispatch, oldResolve := menuInstallDispatch, menuInstallArtifactResolver
	defer func() {
		menuInstallDispatch, menuInstallArtifactResolver = oldDispatch, oldResolve
	}()
	dispatches := 0
	resolutions := 0
	menuInstallArtifactResolver = func(context.Context, Options, config) (xrayartifact.Artifact, error) {
		resolutions++
		return xrayartifact.Artifact{Path: "/tmp/test-xray"}, nil
	}
	menuInstallDispatch = func(context.Context, Options, config, string, []string) (int, []byte, []byte) {
		dispatches++
		return 0, nil, nil
	}
	input := strings.NewReader("4\n8443\nwww.example.com\n0\n")
	var out, errOut bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &errOut, TTY: true}
	menuInstallProxy(context.Background(), bufio.NewScanner(input), opts, config{lang: "en", root: t.TempDir()})
	if dispatches != 0 || resolutions != 0 {
		t.Fatalf("cancel reached artifact/dispatch: resolutions=%d dispatches=%d", resolutions, dispatches)
	}
}

func TestMenuInstallProxySuccessResultIsCompleteInSixLanguagesAndNarrowLayout(t *testing.T) {
	oldDispatch, oldResolve := menuInstallDispatch, menuInstallArtifactResolver
	defer func() {
		menuInstallDispatch, menuInstallArtifactResolver = oldDispatch, oldResolve
	}()
	menuInstallArtifactResolver = func(context.Context, Options, config) (xrayartifact.Artifact, error) {
		return xrayartifact.Artifact{Path: "/tmp/test-xray", Version: "test", SHA256: "abc"}, nil
	}
	menuInstallDispatch = func(context.Context, Options, config, string, []string) (int, []byte, []byte) {
		return 0, []byte(`{"mode":"reality-balance","transport":"raw","tls":"Reality","configPath":"/tmp/config.json","configSha256":"abc123","serviceActive":"active","serviceEnabled":"enabled","nginxManaged":true,"nginxVerified":true,"warnings":["nginx-syntax-verified; routing verified only by the Docker e2e harness"]}`), nil
	}

	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		for _, columns := range []string{"80", "40"} {
			t.Run(lang+"-"+columns, func(t *testing.T) {
				t.Setenv("COLUMNS", columns)
				t.Setenv("LINES", "24")
				input := strings.NewReader("4\n8443\nsni.example.com\n\n1\n0\n")
				var out bytes.Buffer
				opts := Options{In: input, Out: &out, Err: &out}
				cfg := config{lang: lang, root: t.TempDir()}
				menuInstallProxy(t.Context(), bufio.NewScanner(input), opts, cfg)
				raw := stripTerminalControls(out.String())
				text := menuComparableText(raw)
				for _, key := range []string{
					"menu.install.result.title.proxy",
					"menu.install.result.breadcrumb",
					"menu.install.result.ok",
					"menu.install.result.next",
					"menu.install.warning.nginxSyntaxOnly",
					"menu.install.result.exitCode",
					"menu.result.return.install",
				} {
					want := i18n.T(lang, key)
					if key == "menu.install.result.exitCode" {
						want = fmt.Sprintf(want, 0)
					}
					if !strings.Contains(text, menuComparableText(want)) {
						t.Fatalf("missing %s in result (%s):\n%s", key, columns, raw)
					}
				}
				if strings.Contains(raw, menuInstallNginxSyntaxWarning) {
					t.Fatalf("untranslated stable installer warning leaked into result:\n%s", raw)
				}
				if strings.Contains(raw, "menu.install.") || strings.Contains(raw, "menu.result.") {
					t.Fatalf("unresolved catalog key in install result:\n%s", raw)
				}
			})
		}
	}
}

func TestMenuInstallBalanceContextAndCancelledResultRemainUntilReturn(t *testing.T) {
	oldDispatch, oldResolve := menuInstallDispatch, menuInstallArtifactResolver
	defer func() {
		menuInstallDispatch, menuInstallArtifactResolver = oldDispatch, oldResolve
	}()
	dispatches := 0
	menuInstallArtifactResolver = func(context.Context, Options, config) (xrayartifact.Artifact, error) {
		t.Fatal("artifact resolver reached after cancellation")
		return xrayartifact.Artifact{}, nil
	}
	menuInstallDispatch = func(context.Context, Options, config, string, []string) (int, []byte, []byte) {
		dispatches++
		return 0, nil, nil
	}
	input := strings.NewReader("4\n8443\nsni.example.com\n\n0\n0\n")
	var out bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &out}
	cfg := config{lang: "zh", root: t.TempDir()}
	menuInstallProxy(t.Context(), bufio.NewScanner(input), opts, cfg)
	if dispatches != 0 {
		t.Fatalf("cancelled install dispatched %d times", dispatches)
	}
	raw := stripTerminalControls(out.String())
	text := menuComparableText(raw)
	breadcrumb := menuComparableText(i18n.T("zh", "menu.install.balance.task"))
	if !strings.Contains(text, breadcrumb) {
		t.Fatalf("balance task breadcrumb missing:\n%s", raw)
	}
	// The cancelled page is the final painted title; input echoes and the
	// caller's next home redraw do not belong to this frame in the unit harness.
	titleAt := strings.LastIndex(raw, i18n.T("zh", "menu.install.title.proxy"))
	if titleAt < 0 {
		t.Fatalf("cancelled page title missing:\n%s", raw)
	}
	cancelledFrame := raw[titleAt:]
	if !strings.Contains(cancelledFrame, i18n.T("zh", "menu.cancelled")) {
		t.Fatalf("cancelled result missing:\n%s", raw)
	}
	cancelledText := menuComparableText(cancelledFrame)
	for _, want := range []string{
		i18n.T("zh", "menu.install.title.proxy"),
		i18n.T("zh", "menu.install.balance.task"),
		i18n.T("zh", "menu.result.return.install"),
	} {
		if !strings.Contains(cancelledText, menuComparableText(want)) {
			t.Fatalf("cancelled frame missing %q:\n%s", want, cancelledFrame)
		}
	}
	if strings.Contains(cancelledText, menuComparableText(i18n.T("zh", "menu.install.confirm"))) {
		t.Fatalf("cancelled frame retained the confirmation action:\n%s", cancelledFrame)
	}
}

func TestMenuInstallNarrowResultPaginationKeepsEveryFactAndFrameBounded(t *testing.T) {
	t.Setenv("COLUMNS", "40")
	t.Setenv("LINES", "24")
	caps := menuTerminalCaps{Columns: 40, Rows: 23}
	for _, lang := range []string{"fr", "fa", "ko"} {
		rows := []menuRow{
			{Text: "✓ " + i18n.T(lang, "menu.install.result.ok"), Tone: menuToneHealthy, Card: true, Wrap: true},
			{Text: fmt.Sprintf(i18n.T(lang, "menu.install.result.target"), "reality-balance", "raw", "Reality"), Card: true, Wrap: true},
			{Text: fmt.Sprintf(i18n.T(lang, "menu.install.result.service"), localizedServiceState(lang, "active"), localizedServiceState(lang, "enabled")), Card: true, Wrap: true},
			{Text: fmt.Sprintf(i18n.T(lang, "menu.install.result.config"), "/etc/idleleo/conf/xray/config.json", "44eb7a6246ffacc8150ff89bb83290ae4ec2484b48fbcb4428322880685dcf1a"), Card: true, Wrap: true},
			{Text: "✓ " + fmt.Sprintf(i18n.T(lang, "menu.install.result.nginx"), menuLocalizedBool(lang, true)), Card: true, Wrap: true},
			menuInstallWarningRow(i18n.T(lang, "menu.install.warning.nginxSyntaxOnly")),
			{Text: i18n.T(lang, "menu.install.result.next"), Card: true, Wrap: true},
		}
		rows = menuInstallResultRows(lang, 0, rows)
		build := func(summary []menuRow, page, count int) menuPage {
			return menuInstallResultPage(lang, "menu.install.result.title.proxy", summary, page, count)
		}
		pages := menuPaginateResultRows(rows, caps, build)
		if lang == "fr" && len(pages) < 2 {
			t.Fatalf("fr: expected the observed long 40-column result to paginate, got 1 page")
		}
		if len(pages) > 1 && len(pageRowsForCaps(build(pages[0], 0, len(pages)), caps, false)) > caps.Rows {
			t.Fatalf("%s: pager frame itself overflows", lang)
		}
		seen := map[string]bool{}
		for index, pageRows := range pages {
			page := build(pageRows, index, len(pages))
			rendered := pageRowsForCaps(page, caps, false)
			if len(rendered) > caps.Rows {
				t.Fatalf("%s page %d: %d rows exceed %d:\n%+v", lang, index+1, len(rendered), caps.Rows, rendered)
			}
			for _, row := range pageRows {
				for _, part := range wrapMenuDescription(row.Text, 38) {
					seen[part] = true
				}
			}
			if index > 0 && !strings.Contains(page.Title, i18n.T(lang, "menu.install.result.title.proxy")) {
				t.Fatalf("%s continuation lost title", lang)
			}
		}
		for _, row := range rows {
			for _, part := range wrapMenuDescription(row.Text, 38) {
				if !seen[part] {
					t.Fatalf("%s: detail lost by pagination: %q", lang, part)
				}
			}
		}
	}
}

func TestMenuPaginatedResultKeepsFixedActionsVisibleAndFrameBounded(t *testing.T) {
	caps := menuTerminalCaps{Columns: 40, Rows: 23}
	rows := []menuRow{
		{Text: "Result headline", Card: true, Wrap: true},
		{Text: "Configuration validated; service is running.", Card: true, Wrap: true},
		{Text: "Client verification was not completed because the origin timed out; inspect the temporary client diagnostic separately before retrying.", Card: true, Wrap: true},
		{Text: "Next: run diagnostics or open execution details. Existing sessions are not proven to be disconnected.", Card: true, Wrap: true},
		{Text: "Configuration SHA-256: 44eb7a6246ffacc8150ff89bb83290ae4ec2484b48fbcb4428322880685dcf1a", Card: true, Wrap: true},
		{Text: "Rollback verification and current-port facts are retained in the execution report.", Card: true, Wrap: true},
		{Text: "Warnings: no live client probe passed; Nginx syntax alone does not prove routing or data-plane connectivity.", Card: true, Wrap: true},
		{Text: "Detailed diagnostics remain available separately and never claim that existing sessions were disconnected.", Card: true, Wrap: true},
	}
	build := func(summary []menuRow, page, count int) menuPage {
		footer := []menuRow{{Text: "0  Return", Tone: menuToneShortcut}}
		if count > 1 {
			footer = append(footer, menuRow{Text: "N  Next page"}, menuRow{Text: "P  Previous page"})
			summary = append(append([]menuRow{}, summary...), menuRow{Text: fmt.Sprintf("Page %d of %d", page+1, count), Card: true})
		}
		return menuPage{
			Title:   "Nodes / Change public port",
			Summary: summary,
			Sections: []menuSection{{Rows: []menuRow{
				{Text: "D  Run diagnostics", Tone: menuToneAction},
				{Text: "2  View execution details", Tone: menuToneAction},
			}}},
			Footer: footer,
			Prompt: "Select > ",
		}
	}
	pages := menuPaginateResultRows(rows, caps, build)
	if len(pages) < 2 {
		t.Fatal("fixture should require pagination")
	}
	for index, pageRows := range pages {
		page := build(pageRows, index, len(pages))
		rendered := pageRowsForCaps(page, caps, false)
		if len(rendered) > caps.Rows {
			t.Fatalf("page %d has %d rows > %d", index+1, len(rendered), caps.Rows)
		}
		joined := ""
		for _, row := range page.Sections[0].Rows {
			joined += row.Text
		}
		if !strings.Contains(joined, "D  Run diagnostics") || !strings.Contains(joined, "2  View execution details") {
			t.Fatalf("fixed follow-up actions disappeared on page %d", index+1)
		}
	}
}

func TestMenuInstallPagerStatusFitsFortyColumnsInSixLanguages(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		text := fmt.Sprintf(i18n.T(lang, "menu.result.pageStatus"), 2, 2)
		if got := displayColumns("  " + text); got > 40 {
			t.Fatalf("%s pager status width=%d > 40: %q", lang, got, text)
		}
	}
}

func TestMenuInstallFailureDistinguishesRecoveryRequired(t *testing.T) {
	input := strings.NewReader("0\n")
	var out bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &out}
	cfg := config{lang: "en"}
	menuInstallRenderFailure(t.Context(), bufio.NewScanner(input), opts, cfg,
		"menu.install.title.proxy", 10, errors.New("rollback failed; recovery journal kept"))
	raw := stripTerminalControls(out.String())
	text := menuComparableText(raw)
	for _, want := range []string{
		i18n.T("en", "menu.install.result.recoveryNext"),
		fmt.Sprintf(i18n.T("en", "menu.install.result.exitCode"), 10),
		"rollback failed",
	} {
		if !strings.Contains(text, menuComparableText(want)) {
			t.Fatalf("recovery failure result missing %q:\n%s", want, raw)
		}
	}
	if strings.Contains(text, menuComparableText(i18n.T("en", "menu.install.result.failNext"))) {
		t.Fatalf("failed rollback was described as safely cleaned up:\n%s", raw)
	}
}

func TestMenuInstallNginxSyntaxWarningIsLocalizedAndUnknownWarningsPreserved(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		got := menuInstallLocalizedWarning(lang, menuInstallNginxSyntaxWarning)
		want := i18n.T(lang, "menu.install.warning.nginxSyntaxOnly")
		if got != want || got == menuInstallNginxSyntaxWarning {
			t.Fatalf("%s: warning not localized: got %q want %q", lang, got, want)
		}
	}
	const adopted = "existing runtime config /tmp/config.json adopted unchanged (bash-compatible); pass --rewrite-config to replace it explicitly"
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		got := menuInstallLocalizedWarning(lang, adopted)
		want := fmt.Sprintf(i18n.T(lang, "menu.install.warning.configAdopted"), "/tmp/config.json")
		if got != want || !strings.Contains(got, "/tmp/config.json") || strings.Contains(got, "--rewrite-config") {
			t.Fatalf("%s: adopted-config warning not localized with path: got %q want %q", lang, got, want)
		}
	}
	const unknown = "custom installer diagnostic kept verbatim"
	if got := menuInstallLocalizedWarning("zh", unknown); got != unknown {
		t.Fatalf("unknown warning changed: %q", got)
	}
}

func TestMenuInstallPortZeroCancelsWithoutValue(t *testing.T) {
	input := strings.NewReader("0\n")
	var out bytes.Buffer
	port, ok := menuInstallReadPort(t.Context(), bufio.NewScanner(input), Options{In: input, Out: &out, Err: &out}, config{lang: "zh"})
	if ok || port != 0 {
		t.Fatalf("zero returned port=%d ok=%v, want cancellation", port, ok)
	}
}
