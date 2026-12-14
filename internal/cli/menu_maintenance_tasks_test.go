package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/schedule"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
)

func TestMenuShowResultHasSingleInitialPrompt(t *testing.T) {
	input := strings.NewReader("0\n")
	var out, errOut bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &errOut}
	menuShowResult(context.Background(), bufio.NewScanner(input), opts, config{lang: "en"}, menuPage{
		Title:   "Verify backup",
		Summary: []menuRow{{Text: "Backup verification passed.", Card: true}},
	}, nil, "menu.back")
	raw := stripTestANSI(out.String())
	if got := strings.Count(raw, i18n.T("en", "menu.prompt")); got != 1 {
		t.Fatalf("initial result contains %d prompts, want 1: %q", got, raw)
	}
}

func TestMenuShowResultBlankAndInvalidInputRetainResultUntilZero(t *testing.T) {
	input := strings.NewReader("\nx\n0\n")
	var out bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &out, TTY: true}
	action := menuShowResult(context.Background(), bufio.NewScanner(input), opts, config{lang: "en"}, menuPage{
		Title:   "Port change complete",
		Summary: []menuRow{{Text: "443 → 8443", Card: true}},
	}, []menuResultOption{{Key: "2", LabelKey: "menu.result.details"}}, "menu.back")
	if action != "" {
		t.Fatalf("0 returned action %q, want no follow-up option", action)
	}
	if count := strings.Count(stripTestANSI(out.String()), "Port change complete"); count < 1 {
		t.Fatalf("result frame missing: %q", out.String())
	}
	if !strings.Contains(out.String(), i18n.T("en", "menu.invalid")) {
		t.Fatalf("invalid result key was not reported locally: %q", out.String())
	}
}

func TestMenuConfirmRetriesInvalidInputAndKeepsDefaultNo(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
		want  bool
	}{
		{name: "invalid then explicit zero", input: "x\n0\n", want: false},
		{name: "invalid then one", input: "x\n1\n", want: true},
		{name: "blank is default no", input: "\n", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := strings.NewReader(tc.input)
			var out bytes.Buffer
			opts := Options{In: input, Out: &out, Err: &out, TTY: true}
			page := menuPage{Summary: []menuRow{{Text: "Dangerous change", Card: true}}}
			if got := menuConfirmPage(context.Background(), bufio.NewScanner(input), opts, config{lang: "en"}, page); got != tc.want {
				t.Fatalf("confirmed=%v, want %v; output=%q", got, tc.want, out.String())
			}
			if strings.Count(stripTestANSI(out.String()), "Dangerous change") != 1 {
				t.Fatalf("invalid confirmation repainted the whole page instead of retrying locally: %q", out.String())
			}
		})
	}
}

func TestMenuBackupCreateCanVerifySameArchiveWithoutReselecting(t *testing.T) {
	oldCreate, oldVerify := menuBackupCreateDispatch, menuBackupVerifyDispatch
	t.Cleanup(func() {
		menuBackupCreateDispatch, menuBackupVerifyDispatch = oldCreate, oldVerify
	})
	const archive = "/tmp/backup/r111-create-result.tar.gz"
	var verifyArgs []string
	menuBackupCreateDispatch = func(context.Context, Options, config, string, []string) (int, []byte, []byte) {
		return 0, []byte(`{"archive":"` + archive + `","archiveSha256":"abc123","bytes":2048,"files":8}`), nil
	}
	menuBackupVerifyDispatch = func(_ context.Context, _ Options, _ config, _ string, args []string) (int, []byte, []byte) {
		verifyArgs = append([]string{}, args...)
		return 0, []byte(`{"schemaVersion":1,"entries":[{"path":"etc/idleleo/v1/metadata.json"}],"includeGeo":false,"createdAt":"2026-12-14T00:00:00Z"}`), nil
	}
	input := strings.NewReader("1\n1\n0\n")
	var out, errOut bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &errOut}
	menuBackupCreate(context.Background(), bufio.NewScanner(input), opts, config{lang: "en"})
	if got := strings.Join(verifyArgs, " "); !strings.Contains(got, "verify --archive "+archive+" --json") {
		t.Fatalf("verify args=%q, want exact created archive", got)
	}
	text := stripTestANSI(out.String())
	if !strings.Contains(text, i18n.T("en", "menu.maintenance.verify.ok")) {
		t.Fatalf("verification result not shown: %q", text)
	}
}

func TestMenuBackupCreateLocalizesOnlyStableLockReason(t *testing.T) {
	oldCreate := menuBackupCreateDispatch
	t.Cleanup(func() { menuBackupCreateDispatch = oldCreate })
	const lockReason = "another update holds the lock; retry after it finishes"
	for _, lang := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		wrappedReason := strings.TrimSpace(i18n.T(lang, "operation_failed", lockReason))
		menuBackupCreateDispatch = func(context.Context, Options, config, string, []string) (int, []byte, []byte) {
			return 1, nil, []byte(wrappedReason)
		}
		reader := strings.NewReader("1\n0\n")
		var out bytes.Buffer
		opts := Options{In: reader, Out: &out, Err: &out, TTY: true}
		menuBackupCreate(context.Background(), bufio.NewScanner(reader), opts, config{lang: lang})
		text := menuComparableText(out.String())
		if !strings.Contains(text, menuComparableText(i18n.T(lang, "menu.backup.error.updateLockedRetry"))) {
			t.Errorf("%s: localized lock reason missing: %q", lang, out.String())
		}
		if lang != "en" && strings.Contains(text, lockReason) {
			t.Errorf("%s: raw stable lock reason replaced the localized sentence: %q", lang, out.String())
		}
	}

	menuBackupCreateDispatch = func(context.Context, Options, config, string, []string) (int, []byte, []byte) {
		return 1, nil, []byte(lockReason + "\nadditional bounded stderr")
	}
	reader := strings.NewReader("1\n0\n")
	var out bytes.Buffer
	opts := Options{In: reader, Out: &out, Err: &out, TTY: true}
	menuBackupCreate(context.Background(), bufio.NewScanner(reader), opts, config{lang: "zh"})
	if !strings.Contains(out.String(), "additional bounded stderr") {
		t.Fatalf("mixed diagnostic must not be hidden by exact-match translation: %q", out.String())
	}
}

func TestMenuMaintenanceArchiveSelectionUsesManagedDirectory(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "etc/idleleo/backup")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldPath := filepath.Join(dir, "old.tar.gz")
	newPath := filepath.Join(dir, "new.tar.gz")
	for name, body := range map[string]string{oldPath: "old", newPath: "newer"} {
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldTime := time.Now().Add(-time.Hour)
	if err := os.Chtimes(oldPath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ignore.txt"), []byte("no"), 0o600); err != nil {
		t.Fatal(err)
	}

	listing := menuMaintenanceListArchives(root)
	if listing.Err != nil || len(listing.Archives) != 2 {
		t.Fatalf("unexpected listing: %+v err=%v", listing.Archives, listing.Err)
	}
	if listing.Archives[0].Path != newPath || listing.Archives[1].Path != oldPath {
		t.Fatalf("archives not newest-first: %+v", listing.Archives)
	}

	var out, errOut bytes.Buffer
	opts := Options{In: strings.NewReader("1\n"), Out: &out, Err: &errOut, TTY: false}
	got, ok := menuMaintenanceChooseArchive(context.Background(), bufio.NewScanner(opts.In), opts, config{root: root, lang: "en"}, "menu.action.backupVerify")
	if !ok || got != newPath {
		t.Fatalf("selection=%q ok=%v, want %s; stderr=%s", got, ok, newPath, errOut.String())
	}
	text := menuComparableText(out.String())
	for _, want := range []string{"new.tar.gz", "old.tar.gz", i18n.T("en", "menu.maintenance.archive.advanced")} {
		if !strings.Contains(text, menuComparableText(want)) {
			t.Errorf("archive selector omitted %q: %q", want, out.String())
		}
	}
}

func TestMenuMaintenanceArchiveAdvancedPathRemainsAvailable(t *testing.T) {
	root := t.TempDir()
	archive := filepath.Join(t.TempDir(), "outside.tar.gz")
	if err := os.WriteFile(archive, []byte("archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	input := strings.NewReader("a\n" + archive + "\n")
	var out, errOut bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &errOut}
	got, ok := menuMaintenanceChooseArchive(context.Background(), bufio.NewScanner(input), opts, config{root: root, lang: "en"}, "menu.action.backupVerify")
	if !ok || got != archive {
		t.Fatalf("advanced archive=%q ok=%v; stderr=%s", got, ok, errOut.String())
	}
}

func TestMenuMaintenanceCertDefaultsFromTLSMetadataAndSchedule(t *testing.T) {
	root := t.TempDir()
	configRaw := []byte(`{"inbounds":[{"tag":"tls","port":443,"protocol":"vless","settings":{"clients":[]},"streamSettings":{"security":"tls"}}],"outbounds":[]}`)
	writeMenuDailyFixture(t, root, "etc/idleleo/conf/xray/config.json", configRaw, 0o600)
	metadata, err := json.Marshal(store.Metadata{
		SchemaVersion: 1, ActiveEngine: "xray", Role: "node", TLS: "TLS", Transport: "ws",
		RuntimeConfigPath: "etc/idleleo/conf/xray/config.json", RuntimeSHA256: store.HashBytes(configRaw),
		Install: &store.InstallSnapshot{Port: 443, ServerNames: []string{"tls.example.invalid"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	writeMenuDailyFixture(t, root, "etc/idleleo/v1/metadata.json", metadata, 0o600)

	data := emptyMenuDailyData()
	data.TLS = menuDataValue[string]{State: menuDataKnown, Value: "TLS"}
	defaults := menuMaintenanceCertDefaultsFor(config{root: root}, data)
	if defaults.Err != nil || defaults.Domain != "tls.example.invalid" {
		t.Fatalf("TLS domain prefill=%q err=%v", defaults.Domain, defaults.Err)
	}
	if want := filepath.Join(root, "etc/idleleo/conf"); defaults.Webroot != want {
		t.Fatalf("default webroot=%q, want %q", defaults.Webroot, want)
	}
	if defaults.CertRel != menuMaintenanceCertRel || defaults.KeyRel != menuMaintenanceKeyRel {
		t.Fatalf("managed output paths changed: %+v", defaults)
	}

	saved := schedule.Config{
		SchemaVersion: 1, CertDomain: "schedule.example.invalid", CertWebroot: "etc/idleleo/acme-webroot",
		CertFile: "etc/idleleo/cert/custom.crt", CertKeyFile: "etc/idleleo/cert/custom.key",
	}
	body, err := json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	writeMenuDailyFixture(t, root, schedule.ConfigRel, body, 0o600)
	defaults = menuMaintenanceCertDefaultsFor(config{root: root}, data)
	if defaults.Domain != saved.CertDomain || defaults.Webroot != filepath.Join(root, saved.CertWebroot) {
		t.Fatalf("schedule domain/webroot prefill not honored: %+v", defaults)
	}
	if defaults.CertRel != menuMaintenanceCertRel || defaults.KeyRel != menuMaintenanceKeyRel {
		t.Fatalf("interactive issuance must keep managed output paths: %+v", defaults)
	}
}

func TestMenuMaintenanceCertDoesNotUseRealitySNIAsDomain(t *testing.T) {
	root := t.TempDir()
	metadata, err := json.Marshal(store.Metadata{
		SchemaVersion: 1, ActiveEngine: "xray", Role: "node", TLS: "Reality", Transport: "tcp",
		RuntimeConfigPath: "etc/idleleo/conf/xray/config.json",
		Install:           &store.InstallSnapshot{Port: 443, ServerNames: []string{"camouflage.example.invalid"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	writeMenuDailyFixture(t, root, "etc/idleleo/v1/metadata.json", metadata, 0o600)
	data := emptyMenuDailyData()
	data.TLS = menuDataValue[string]{State: menuDataKnown, Value: "Reality"}
	defaults := menuMaintenanceCertDefaultsFor(config{root: root}, data)
	if defaults.Domain != "" {
		t.Fatalf("Reality SNI must not become an ACME domain: %q", defaults.Domain)
	}
}

func TestMenuMaintenanceRestoreCancelAndEOFCreateNothing(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
	}{
		{name: "zero at archive", input: "0\n"},
		{name: "EOF at archive", input: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			markSandbox(t, root)
			dir := filepath.Join(root, "etc/idleleo/backup")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			archive := filepath.Join(dir, "manual.tar.gz")
			if err := os.WriteFile(archive, []byte("not-a-valid-archive"), 0o600); err != nil {
				t.Fatal(err)
			}
			before := snapshot(t, root)
			input := strings.NewReader(tc.input)
			var out, errOut bytes.Buffer
			opts := Options{In: input, Out: &out, Err: &errOut}
			if handled := runMenuMaintenanceTask(context.Background(), bufio.NewScanner(input), opts, config{root: root, lang: "en"}, menuChoice{mode: "backup-restore"}, emptyMenuDailyData()); !handled {
				t.Fatal("restore mode was not handled")
			}
			after := snapshot(t, root)
			assertSnapshotEqual(t, before, after)
		})
	}
}

func TestMenuMaintenanceRestoreDeclineAfterPreviewWritesNothing(t *testing.T) {
	root := fixture(t)
	markSandbox(t, root)
	archive := filepath.Join(root, "etc/idleleo/backup/manual.tar.gz")
	if code, _, errOut := run(t, "--root", root, "backup", "create", "--out", archive, "--container"); code != 0 {
		t.Fatalf("create backup rc=%d stderr=%s", code, errOut)
	}
	live := filepath.Join(root, "etc/idleleo/conf/xray/config.json")
	changed := []byte(strings.TrimSpace(mustReadFile(t, live)) + "\n")
	if err := os.WriteFile(live, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, root)
	input := strings.NewReader("1\n\n") // select archive, then empty means No.
	var out, errOut bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &errOut}
	menuBackupRestoreTask(context.Background(), bufio.NewScanner(input), opts, config{root: root, lang: "en"})
	after := snapshot(t, root)
	assertSnapshotEqual(t, before, after)
	text := menuComparableText(out.String())
	if !strings.Contains(text, menuComparableText(i18n.T("en", "menu.confirm.defaultNo"))) ||
		!strings.Contains(text, menuComparableText(i18n.T("en", "menu.cancelled"))) {
		t.Fatalf("default-No confirmation/cancel was not visible: %q", out.String())
	}
}

func TestMenuMaintenanceScheduleRemoveBlankAndEOFDefaultNo(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
	}{
		{name: "blank means No", input: "\n"},
		{name: "EOF means No", input: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			markSandbox(t, root)
			unit := filepath.Join(root, schedule.UnitRel)
			if err := os.MkdirAll(filepath.Dir(unit), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(unit, []byte("[Service]\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			before := snapshot(t, root)
			input := strings.NewReader(tc.input)
			var out, errOut bytes.Buffer
			opts := Options{In: input, Out: &out, Err: &errOut}
			menuMaintenanceScheduleRemove(context.Background(), bufio.NewScanner(input), opts, config{root: root, lang: "en"}, "")
			after := snapshot(t, root)
			assertSnapshotEqual(t, before, after)
			if _, err := os.Stat(unit); err != nil {
				t.Fatalf("declined schedule removal deleted unit: %v", err)
			}
			if tc.input == "\n" && !strings.Contains(menuComparableText(out.String()), menuComparableText(i18n.T("en", "menu.confirm.defaultNo"))) {
				t.Fatalf("default-No warning missing: %q", out.String())
			}
		})
	}
}

func TestMenuMaintenanceScheduleInstallPreservesSavedSettings(t *testing.T) {
	saved := schedule.Config{
		SchemaVersion: 1, IntervalSeconds: 7200, Jobs: []string{"cert-renew"},
		GeodataURL: "https://geodata.example.invalid", CertDomain: "tls.example.invalid",
		CertWebroot: "etc/idleleo/conf", CertFile: "etc/idleleo/cert/xray.crt", CertKeyFile: "etc/idleleo/cert/xray.key",
		ACMEDirectory: schedule.ACMEProductionDirectory, ACMEEmail: "ops@example.invalid", AlertWebhook: "https://alert.example.invalid",
	}
	args, argsErr := menuMaintenanceScheduleInstallArgs(t.TempDir(), saved, saved.CertDomain, saved.CertWebroot, saved.CertFile, saved.CertKeyFile)
	if argsErr != nil {
		t.Fatal(argsErr)
	}
	for _, want := range [][2]string{
		{"--interval", "7200"}, {"--geodata-url", saved.GeodataURL},
		{"--cert-domain", saved.CertDomain}, {"--cert-webroot", saved.CertWebroot},
		{"--cert-out", saved.CertFile}, {"--cert-key-out", saved.CertKeyFile},
		{"--acme-email", saved.ACMEEmail}, {"--alert-webhook", saved.AlertWebhook},
	} {
		if !containsAdjacent(args, want[0], want[1]) {
			t.Errorf("install args missing %q %q: %#v", want[0], want[1], args)
		}
	}
	if !containsArg(args, "--acme-production") {
		t.Fatalf("production ACME choice was not preserved: %#v", args)
	}
}

func TestMenuMaintenancePerJobRemoveShowsWholeTimerImpact(t *testing.T) {
	root := t.TempDir()
	markSandbox(t, root)
	unit := filepath.Join(root, schedule.TimerRel)
	if err := os.MkdirAll(filepath.Dir(unit), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unit, []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	input := strings.NewReader("\n")
	var out, errOut bytes.Buffer
	opts := Options{In: input, Out: &out, Err: &errOut}
	handled := runMenuMaintenanceTask(context.Background(), bufio.NewScanner(input), opts,
		config{root: root, lang: "en"}, menuChoice{mode: "cert-schedule-remove"}, emptyMenuDailyData())
	if !handled || !strings.Contains(menuComparableText(out.String()), menuComparableText(i18n.T("en", "menu.maintenance.schedule.fullRemoveNote"))) {
		t.Fatalf("whole-timer impact was not disclosed: handled=%v out=%q", handled, out.String())
	}
	if _, err := os.Stat(unit); err != nil {
		t.Fatalf("default-No removed timer: %v", err)
	}
}

func mustReadFile(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func containsAdjacent(args []string, flag, value string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag && args[i+1] == value {
			return true
		}
	}
	return false
}

func containsArg(args []string, want string) bool {
	for _, arg := range args {
		if arg == want {
			return true
		}
	}
	return false
}

func assertSnapshotEqual(t *testing.T, before, after map[string]string) {
	t.Helper()
	if len(before) != len(after) {
		t.Fatalf("file count changed: before=%d after=%d", len(before), len(after))
	}
	for path, oldHash := range before {
		if after[path] != oldHash {
			t.Fatalf("file changed after cancellation: %s", path)
		}
	}
}
