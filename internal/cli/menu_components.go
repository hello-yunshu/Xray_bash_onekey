package cli

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/acme"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/release"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/schedule"
)

func menuComponentPreflightDetail(lang, component, detail string) string {
	clean := strings.TrimSpace(detail)
	switch clean {
	case "preflight never replaces the artifact or restarts a service; run `idleleo update " + component + "` to activate":
		return fmt.Sprintf(i18n.T(lang, "menu.component.preflight.serviceStarts"), sanitizeMenuText(component))
	case "requires an activated service and a real client; check after activation with `idleleo doctor --deep`":
		return i18n.T(lang, "menu.component.preflight.clientConnects")
	case "candidate loaded the installed config":
		return i18n.T(lang, "menu.component.preflight.configLoaded")
	default:
		return menuFirstLine(clean)
	}
}

// menuConfigureComponentChannel collects the signed feed address in the
// product flow, then writes it only after an explicit default-No confirmation.
// The CLI/core remains the sole owner of validation and persistence.
func menuConfigureComponentChannel(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config) {
	manifestURL, ok := menuReadInputPage(ctx, scanner, opts, cfg, func(c config) menuInputPage {
		return menuInputPage{
			Title:      i18n.T(c.lang, "menu.component.channel.title"),
			Breadcrumb: i18n.T(c.lang, "menu.component.title"),
			Summary: []menuRow{
				{Text: i18n.T(c.lang, "menu.component.channel.explainer"), Tone: menuToneNormal, Card: true, Wrap: true},
				{Text: i18n.T(c.lang, "menu.component.channel.signatureOnly"), Tone: menuToneWarning, Card: true, Wrap: true},
			},
			Prompt:    i18n.T(c.lang, "menu.component.channel.prompt"),
			Help:      []menuRow{{Text: i18n.T(c.lang, "menu.component.channel.help"), Tone: menuToneMuted, Card: true, Wrap: true}},
			Sensitive: true,
			Validate: func(value string) string {
				u, err := url.Parse(value)
				if err != nil || u.Scheme != "https" || u.User != nil || release.ValidateManifestURL(value) != nil {
					return i18n.T(c.lang, "menu.component.channel.invalid")
				}
				return ""
			},
		}
	})
	if !ok || ctx.Err() != nil {
		return
	}

	u, _ := url.Parse(manifestURL) // The input validator already accepted this URL.
	hostName := sanitizeMenuText(u.Hostname())
	page := menuPage{
		Title:      i18n.T(cfg.lang, "menu.component.channel.title"),
		Breadcrumb: i18n.T(cfg.lang, "menu.component.title"),
		Summary: []menuRow{
			{Text: i18n.T(cfg.lang, "menu.component.channel.confirmHost", hostName), Tone: menuToneNormal, Card: true, Wrap: true},
			{Text: i18n.T(cfg.lang, "menu.component.channel.noBinaryChange"), Tone: menuToneMuted, Card: true, Wrap: true},
			{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Card: true, Wrap: true},
		},
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
			{Text: "1  " + i18n.T(cfg.lang, "menu.confirm.yes"), Tone: menuToneAction},
			{Text: "0  " + i18n.T(cfg.lang, "menu.cancel"), Tone: menuToneShortcut},
		}}},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	if !menuConfirmPage(ctx, scanner, opts, cfg, page) || ctx.Err() != nil {
		menuRenderCancelled(opts, cfg)
		return
	}

	args := []string{"component", "configure", "--manifest-url", manifestURL, "--json"}
	if cfg.root != "/" || host.InContainer() {
		args = append(args, "--container")
	}
	code, raw, errRaw := menuDispatchJSONErr(ctx, opts, cfg, "update", args)
	var result struct {
		SchemaVersion int    `json:"schemaVersion"`
		ManifestURL   string `json:"manifestUrl"`
	}
	if code != 0 || json.Unmarshal(raw, &result) != nil || result.SchemaVersion == 0 {
		_ = errRaw // The display intentionally avoids echoing an operator-supplied URL.
		menuShowResult(ctx, scanner, opts, cfg, menuPage{
			Title:   i18n.T(cfg.lang, "menu.component.channel.title"),
			Summary: []menuRow{{Text: i18n.T(cfg.lang, "menu.component.channel.saveFailed"), Tone: menuToneError, Card: true, Wrap: true}},
		}, nil, "menu.back")
		return
	}
	menuShowResult(ctx, scanner, opts, cfg, menuPage{
		Title: i18n.T(cfg.lang, "menu.component.channel.title"),
		Summary: []menuRow{
			{Text: i18n.T(cfg.lang, "menu.component.channel.saved"), Tone: menuToneSuccess, Card: true, Wrap: true},
			{Text: i18n.T(cfg.lang, "menu.component.channel.next"), Tone: menuToneMuted, Card: true, Wrap: true},
		},
	}, nil, "menu.back")
}

// menuComponentManifest resolves the independently configured, signed
// Xray/Nginx component channel. It never reuses the Go manager channel.
func menuComponentManifest(ctx context.Context, opts Options, cfg config) (string, bool) {
	code, raw, _ := menuDispatchJSONErr(ctx, opts, cfg, "update", []string{"component", "status", "--json"})
	if code != 0 {
		return "", false
	}
	var status struct {
		Configured  bool   `json:"configured"`
		ManifestURL string `json:"manifestUrl"`
	}
	if json.Unmarshal(raw, &status) != nil || !status.Configured || strings.TrimSpace(status.ManifestURL) == "" {
		return "", false
	}
	return strings.TrimSpace(status.ManifestURL), true
}

// menuComponentUpdateTask is the component-update entry point: it runs the
// signed-manifest/digest preflight, shows what the preflight proved, asks for
// an explicit confirmation and then applies through the same core.
func menuComponentUpdateTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, component string) {
	manifest, ok := menuComponentManifest(ctx, opts, cfg)
	if !ok {
		menuShowResult(ctx, scanner, opts, cfg, menuPage{
			Title: i18n.T(cfg.lang, "menu.component.title"),
			Summary: []menuRow{
				{Text: i18n.T(cfg.lang, "menu.component.manifestMissing"), Tone: menuToneWarning, Card: true, Wrap: true},
				{Text: i18n.T(cfg.lang, "menu.component.channel.setupHint"), Tone: menuToneMuted, Card: true, Wrap: true},
			},
		}, nil, "menu.back")
		return
	}
	preflightArgs := []string{"preflight", "--component", component, "--manifest", manifest, "--json"}
	code, raw, errRaw := menuDispatchJSONErr(ctx, opts, cfg, "update", preflightArgs)
	var pre menuComponentPreflightReport
	if parseErr := json.Unmarshal(raw, &pre); parseErr != nil || code != 0 {
		detail := menuFailureDetail(raw, errRaw)
		if detail == "" {
			detail = i18n.T(cfg.lang, "menu.unknown")
		}
		menuShowResult(ctx, scanner, opts, cfg, menuPage{
			Title: i18n.T(cfg.lang, "menu.component.title"),
			Summary: []menuRow{
				{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.component.preflightFailed"), sanitizeMenuText(detail)), Tone: menuToneError, Card: true, Wrap: true},
				{Text: i18n.T(cfg.lang, "menu.component.nothingChanged"), Tone: menuToneMuted, Card: true, Wrap: true},
			},
		}, nil, "menu.back")
		return
	}
	rows := []menuRow{
		{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.component.preflightOk"), sanitizeMenuText(component)), Tone: menuToneSuccess, Card: true, Wrap: true},
		menuLocalizedCountRow(cfg.lang, "menu.component.versions", sanitizeMenuText(pre.PreviousVersion), sanitizeMenuText(pre.CandidateVersion)),
		menuLocalizedCountRow(cfg.lang, "menu.component.digest", sanitizeMenuText(pre.SHA256), pre.SizeBytes),
	}
	if !pre.Compatible {
		rows = append(rows, menuRow{Text: "! " + i18n.T(cfg.lang, "menu.component.incompatible"), Tone: menuToneWarning, Card: true, Wrap: true})
	}
	for _, level := range pre.Levels {
		detail := menuComponentPreflightDetail(cfg.lang, component, level.Detail)
		rows = append(rows, menuRow{
			Text: fmt.Sprintf("%s  %s  %s", sanitizeMenuText(level.Name), strings.ToUpper(sanitizeMenuText(level.Status)), detail),
			Tone: menuToneMuted, Wrap: true, Card: true,
		})
	}
	rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Card: true, Wrap: true})
	page := menuPage{
		Title:   i18n.T(cfg.lang, "menu.component.title"),
		Summary: rows,
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
			{Text: "1  " + fmt.Sprintf(i18n.T(cfg.lang, "menu.component.apply"), sanitizeMenuText(component)), Tone: menuToneAction},
			{Text: "0  " + i18n.T(cfg.lang, "menu.cancel"), Tone: menuToneShortcut},
		}}},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	if !menuConfirmPage(ctx, scanner, opts, cfg, page) {
		menuRenderCancelled(opts, cfg)
		return
	}
	applyArgs := []string{component, "--manifest", manifest, "--json"}
	if cfg.root != "/" || host.InContainer() {
		applyArgs = append(applyArgs, "--container")
	}
	code, raw, errRaw = menuDispatchJSONErr(ctx, opts, cfg, "update", applyArgs)
	var report menuComponentApplyReport
	parseErr := json.Unmarshal(raw, &report)
	resultRows := make([]menuRow, 0, 6)
	if code != 0 || parseErr != nil {
		detail := menuFailureDetail(raw, errRaw)
		if detail == "" {
			detail = i18n.T(cfg.lang, "menu.unknown")
		}
		resultRows = append(resultRows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.component.failed"), sanitizeMenuText(component), sanitizeMenuText(detail)), Tone: menuToneError, Card: true, Wrap: true})
		if report.RolledBack {
			resultRows = append(resultRows, menuRow{Text: i18n.T(cfg.lang, "menu.component.rolledBack"), Tone: menuToneWarning, Card: true, Wrap: true})
		}
		menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.component.title"), Summary: resultRows}, nil, "menu.back")
		return
	}
	resultRows = append(resultRows,
		menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.component.applied"), sanitizeMenuText(component)), Tone: menuToneSuccess, Card: true, Wrap: true},
		menuLocalizedCountRow(cfg.lang, "menu.component.versions", sanitizeMenuText(report.PreviousVersion), sanitizeMenuText(report.NewVersion)),
		menuLocalizedCountRow(cfg.lang, "menu.component.verified", report.Verified, report.Health, report.Restarted),
		menuServiceReadinessRow(ctx, cfg),
	)
	if report.BackupPath != "" {
		resultRows = append(resultRows, menuLocalizedCountRow(cfg.lang, "menu.component.backup", sanitizeMenuText(report.BackupPath)))
	}
	if report.RolledBack {
		resultRows = append(resultRows, menuRow{Text: i18n.T(cfg.lang, "menu.component.rolledBack"), Tone: menuToneWarning, Card: true, Wrap: true})
	}
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.component.title"), Summary: resultRows}, nil, "menu.back")
}

type menuComponentPreflightReport struct {
	Component        string `json:"component"`
	Action           string `json:"action"`
	PreviousVersion  string `json:"previousVersion"`
	CandidateVersion string `json:"candidateVersion"`
	Compatible       bool   `json:"compatible"`
	Readiness        string `json:"readiness"`
	SHA256           string `json:"sha256"`
	SizeBytes        int64  `json:"sizeBytes"`
	DigestVerified   bool   `json:"digestVerified"`
	Levels           []struct {
		Name   string `json:"name"`
		Status string `json:"status"`
		Detail string `json:"detail"`
	} `json:"levels"`
}

type menuComponentApplyReport struct {
	Component       string `json:"component"`
	Action          string `json:"action"`
	PreviousVersion string `json:"previousVersion"`
	NewVersion      string `json:"newVersion"`
	SHA256          string `json:"sha256"`
	Verified        bool   `json:"verified"`
	Health          bool   `json:"health"`
	Restarted       bool   `json:"restarted"`
	RolledBack      bool   `json:"rolledBack"`
	BackupPath      string `json:"backupPath"`
}

// menuGeoDataTask refreshes the GeoData assets as its own task, separate from
// the manager and component updates: it reports which files changed and whether
// the applicable service behaviour could be confirmed.
func menuGeoDataTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, data menuDailyData) {
	if data.Installation.State != menuDataKnown {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "menu.unavailable"))
		return
	}
	before := menuGeoDataSnapshot(cfg)
	page := menuPage{
		Title: i18n.T(cfg.lang, "menu.geodata.title"),
		Summary: []menuRow{
			{Text: i18n.T(cfg.lang, "menu.geodata.impact"), Tone: menuToneNormal, Card: true, Wrap: true},
			{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Card: true, Wrap: true},
		},
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
			{Text: "1  " + i18n.T(cfg.lang, "menu.confirm.yes"), Tone: menuToneAction},
			{Text: "0  " + i18n.T(cfg.lang, "menu.cancel"), Tone: menuToneShortcut},
		}}},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	if !menuConfirmPage(ctx, scanner, opts, cfg, page) {
		menuRenderCancelled(opts, cfg)
		return
	}
	code, raw, errRaw := menuDispatchJSONErr(ctx, opts, cfg, "schedule", []string{"run", "--jobs", "geodata-refresh", "--json"})
	var report struct {
		Results []struct {
			Job    string `json:"job"`
			Result string `json:"result"`
			Detail string `json:"detail"`
		} `json:"results"`
	}
	parseErr := json.Unmarshal(raw, &report)
	rows := make([]menuRow, 0, 6)
	if parseErr != nil || len(report.Results) == 0 {
		detail := menuFailureDetail(raw, errRaw)
		if detail == "" {
			detail = i18n.T(cfg.lang, "menu.unknown")
		}
		rows = append(rows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.geodata.failed"), sanitizeMenuText(detail)), Tone: menuToneError, Card: true, Wrap: true})
		menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.geodata.title"), Summary: rows}, nil, "menu.back")
		return
	}
	result := report.Results[0]
	after := menuGeoDataSnapshot(cfg)
	changed := menuGeoDataChanges(before, after)
	switch strings.ToLower(strings.TrimSpace(result.Result)) {
	case "ok", "success":
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.geodata.ok"), Tone: menuToneSuccess, Card: true, Wrap: true})
	case "failed":
		rows = append(rows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.geodata.failed"), sanitizeMenuText(menuFirstLine(result.Detail))), Tone: menuToneError, Card: true, Wrap: true})
	default:
		rows = append(rows, menuRow{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.geodata.skipped"), sanitizeMenuText(result.Result)), Tone: menuToneWarning, Card: true, Wrap: true})
	}
	if len(changed) == 0 {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.geodata.noFiles"), Tone: menuToneWarning, Card: true, Wrap: true})
	}
	for _, item := range changed {
		rows = append(rows, menuLocalizedCountRow(cfg.lang, "menu.geodata.file", item.Name, item.Bytes, item.SHA256[:12]))
	}
	rows = append(rows, menuServiceReadinessRow(ctx, cfg))
	if code != 0 && len(changed) > 0 {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.geodata.partial"), Tone: menuToneWarning, Card: true, Wrap: true})
	}
	menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.geodata.title"), Summary: rows}, nil, "menu.back")
}

type menuGeoDataFile struct {
	Name   string
	Bytes  int64
	SHA256 string
}

// menuGeoDataSnapshot records the on-disk GeoData state so a refresh can prove
// which files actually changed instead of echoing the job's own claim.
func menuGeoDataSnapshot(cfg config) []menuGeoDataFile {
	paths, err := host.NewPaths(cfg.root)
	if err != nil {
		return nil
	}
	// The refresh job writes wherever the scheduler is configured to write.
	// Guessing a stock path made every successful refresh look like a no-op.
	rel := schedule.GeodataDirRel
	if installed, loadErr := schedule.LoadConfig(cfg.root); loadErr == nil && installed.GeodataDir != "" {
		rel = installed.GeodataDir
	}
	dir := filepathJoinRoot(paths, rel)
	files := []menuGeoDataFile{}
	for _, name := range []string{"geoip.dat", "geosite.dat"} {
		path := dir + "/" + name
		info, statErr := os.Stat(path)
		if statErr != nil {
			continue
		}
		body, readErr := os.ReadFile(path)
		if readErr != nil {
			continue
		}
		sum := sha256.Sum256(body)
		files = append(files, menuGeoDataFile{Name: name, Bytes: info.Size(), SHA256: hex.EncodeToString(sum[:])})
	}
	return files
}

func filepathJoinRoot(paths host.Paths, rel string) string {
	if joined, err := paths.Join(rel, false); err == nil {
		return joined
	}
	return strings.TrimSuffix(paths.Root, "/") + "/" + rel
}

func menuGeoDataChanges(before, after []menuGeoDataFile) []menuGeoDataFile {
	previous := map[string]string{}
	for _, item := range before {
		previous[item.Name] = item.SHA256
	}
	changed := make([]menuGeoDataFile, 0, len(after))
	for _, item := range after {
		if previous[item.Name] != item.SHA256 {
			changed = append(changed, item)
		}
	}
	return changed
}

var menuCertRenewDispatch = menuDispatchJSONErr

// menuCertRenewTask runs the configured renewal job from the menu and proves
// the outcome from the installed certificate itself: a fingerprint change is a
// renewal, an unchanged fingerprint is not, and a dry run is never reported as
// one.
func menuCertRenewTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, data menuDailyData) {
	certPath, hasPath := menuCertFilePath(cfg)
	before := menuCertFingerprint(certPath, hasPath)
	inspection := acme.Inspection{}
	if hasPath {
		if ins, err := acme.Inspect(certPath, schedule.CertRenewWindow); err == nil {
			inspection = ins
		}
	}
	rows := []menuRow{}
	switch {
	case inspection.Missing || (!hasPath && before == ""):
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.certRenew.state.missing"), Tone: menuToneWarning, Card: true, Wrap: true})
	case inspection.UserManaged:
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.certRenew.state.userManaged"), Tone: menuToneWarning, Card: true, Wrap: true})
	case inspection.Due:
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.certRenew.state.due", inspection.RemainingDays), Tone: menuToneWarning, Card: true, Wrap: true})
	default:
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.certRenew.state.notDue", inspection.RemainingDays), Tone: menuToneMuted, Card: true, Wrap: true})
	}
	rows = append(rows,
		menuRow{Text: i18n.T(cfg.lang, "menu.certRenew.impact"), Tone: menuToneNormal, Card: true, Wrap: true},
		menuRow{Text: i18n.T(cfg.lang, "menu.confirm.certRenewNow"), Tone: menuToneNormal, Card: true, Wrap: true},
		menuRow{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Card: true, Wrap: true},
	)
	// The question belongs to the impact block; the option stays one short word
	// so "0  Cancel" keeps its alignment on a narrow terminal.
	page := menuPage{
		Title:      i18n.T(cfg.lang, "menu.category.4"),
		Breadcrumb: i18n.T(cfg.lang, "menu.certRenew.title"),
		Summary:    rows,
		Sections: []menuSection{{SeparatorBefore: true, Rows: []menuRow{
			{Text: "1  " + i18n.T(cfg.lang, "menu.confirm.yes"), Tone: menuToneAction},
			{Text: "0  " + i18n.T(cfg.lang, "menu.cancel.default"), Tone: menuToneShortcut},
		}}},
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	if !menuConfirmPage(ctx, scanner, opts, cfg, page) {
		menuRenderCancelled(opts, cfg)
		return
	}
	_, raw, errRaw := menuCertRenewDispatch(ctx, opts, cfg, "schedule", []string{"run", "--jobs", "cert-renew", "--json"})
	var report struct {
		Results []struct {
			Job    string `json:"job"`
			Result string `json:"result"`
			Detail string `json:"detail"`
			At     string `json:"at"`
		} `json:"results"`
	}
	parseErr := json.Unmarshal(raw, &report)
	after := menuCertFingerprint(certPath, hasPath)
	afterInspection := acme.Inspection{}
	if hasPath {
		if ins, err := acme.Inspect(certPath, schedule.CertRenewWindow); err == nil {
			afterInspection = ins
		}
	}
	if parseErr != nil || len(report.Results) == 0 {
		detail := menuFailureDetail(raw, errRaw)
		if detail == "" {
			detail = i18n.T(cfg.lang, "menu.unknown")
		}
		resultRows := []menuRow{{Text: fmt.Sprintf(i18n.T(cfg.lang, "menu.certRenew.result.failed"), sanitizeMenuText(detail)), Tone: menuToneError, Card: true, Wrap: true}}
		menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.certRenew.title"), Summary: resultRows}, nil, "menu.back")
		return
	}
	result := report.Results[0]
	renewed := before != "" && after != "" && before != after
	buildResultRows := func(c config) []menuRow {
		resultRows := []menuRow{}
		switch {
		case strings.EqualFold(result.Result, "failed"):
			resultRows = append(resultRows, menuRow{Text: fmt.Sprintf(i18n.T(c.lang, "menu.certRenew.result.failed"), sanitizeMenuText(menuFirstLine(result.Detail))), Tone: menuToneError, Card: true, Wrap: true})
		case renewed:
			resultRows = append(resultRows,
				menuRow{Text: i18n.T(c.lang, "menu.certRenew.result.ok"), Tone: menuToneSuccess, Card: true, Wrap: true},
				menuRow{Text: "✓ " + i18n.T(c.lang, "menu.certRenew.result.changed", before[:12], after[:12]), Tone: menuToneSuccess, Card: true, Wrap: true},
			)
			if afterInspection.NotAfter != "" {
				resultRows = append(resultRows, menuLocalizedCountRow(c.lang, "menu.certRenew.result.validity", sanitizeMenuText(afterInspection.NotAfter), afterInspection.RemainingDays))
			}
			resultRows = append(resultRows, menuServiceReadinessRow(ctx, c))
			resultRows = append(resultRows, menuRow{Text: "! " + i18n.T(c.lang, "menu.certRenew.result.tlsUnverified"), Tone: menuToneWarning, Card: true, Wrap: true})
		case strings.EqualFold(result.Result, "skipped"):
			resultRows = append(resultRows, menuRow{Text: fmt.Sprintf(i18n.T(c.lang, "menu.certRenew.result.skipped"), sanitizeMenuText(menuFirstLine(result.Detail))), Tone: menuToneWarning, Card: true, Wrap: true})
		default:
			resultRows = append(resultRows,
				menuRow{Text: i18n.T(c.lang, "menu.certRenew.result.notDue"), Tone: menuToneMuted, Card: true, Wrap: true},
				menuRow{Text: i18n.T(c.lang, "menu.certRenew.result.dryRunNotRenewal"), Tone: menuToneMuted, Card: true, Wrap: true},
			)
			if detail := menuFirstLine(result.Detail); detail != "" {
				resultRows = append(resultRows, menuRow{Text: detail, Tone: menuToneMuted, Card: true, Wrap: true})
			}
		}
		return resultRows
	}
	options := []menuResultOption{{Key: "2", LabelKey: "menu.result.details"}}
	for {
		cfg = menuSessionConfig(cfg)
		action := menuShowResult(ctx, scanner, opts, cfg, menuPage{Title: i18n.T(cfg.lang, "menu.certRenew.title"), Summary: buildResultRows(cfg)}, options, "menu.back")
		if action != "2" {
			return
		}
		cfg = menuDetailPageRows(ctx, scanner, opts, cfg, "menu.result.details", "menu.result.return", func(c config) []menuRow {
			return []menuRow{
				menuLocalizedCountRow(c.lang, "menu.certRenew.result.jobState", sanitizeMenuText(result.Result)),
				{Text: menuFirstLine(result.Detail), Tone: menuToneMuted, Card: true, Wrap: true},
				menuLocalizedCountRow(c.lang, "menu.certRenew.result.fingerprint", menuShortHash(before), menuShortHash(after)),
			}
		})
	}
}

func menuShortHash(value string) string {
	if value == "" {
		return "-"
	}
	if len(value) > 16 {
		return value[:16]
	}
	return value
}

func menuCertFingerprint(path string, ok bool) string {
	if !ok || path == "" {
		return ""
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// menuCertFilePath resolves the certificate the renewal job would rewrite. It is
// read-only and mirrors the schedule configuration when present.
func menuCertFilePath(cfg config) (string, bool) {
	paths, err := host.NewPaths(cfg.root)
	if err != nil {
		return "", false
	}
	rel := "etc/idleleo/cert/xray.crt"
	if schedulePath, err := paths.Join(schedule.ConfigRel, false); err == nil {
		if raw, readErr := os.ReadFile(schedulePath); readErr == nil {
			var saved struct {
				CertFile string `json:"certFile"`
			}
			if json.Unmarshal(raw, &saved) == nil && strings.TrimSpace(saved.CertFile) != "" {
				rel = strings.TrimPrefix(strings.TrimSpace(saved.CertFile), "/")
			}
		}
	}
	path, err := paths.Join(rel, false)
	if err != nil {
		return "", false
	}
	if _, statErr := os.Stat(path); statErr != nil {
		return path, false
	}
	return path, true
}
