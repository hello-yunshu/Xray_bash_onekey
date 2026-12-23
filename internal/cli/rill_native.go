package cli

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/change"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/rill"
)

// rillNativeCommand exposes the Go-native Rill orchestration surface.
func rillNativeCommand(ctx context.Context, opts Options, cfg config, sub string, args []string) int {
	if rc, ok := checkFlags(opts, cfg, args, "rill "+sub); ok && rc != 0 {
		return rc
	}
	cfg.json = cfg.json || hasFlag(args, "--json")
	root := rillRoot(cfg, args)
	writeJSONOut := func(v any, text string) int {
		if cfg.json {
			return writeJSON(opts, v)
		}
		fmt.Fprint(opts.Out, text)
		if !strings.HasSuffix(text, "\n") {
			fmt.Fprintln(opts.Out)
		}
		return 0
	}
	switch sub {
	case "self-check":
		rep := rill.IntegrationSelfCheck(root)
		if rep.OK {
			return writeJSONOut(rep, fmt.Sprintf("selfCheck=ok units=%d missing=%d capabilities=%t hostContract=%t",
				len(rep.UnitsPresent), len(rep.UnitsMissing), rep.Capabilities, rep.HostContract))
		}
		rc := writeJSONOut(rep, "selfCheck=failed reasons="+strings.Join(rep.Reasons, "; "))
		if !cfg.json {
			return 1
		}
		return rc
	case "host-health":
		rep := rill.HostHealthy(root)
		fmt.Fprintf(opts.Out, "healthy=%t reasons=%s\n", rep.Healthy, strings.Join(rep.Reasons, "; "))
		if !rep.Healthy {
			return 1
		}
		return 0
	case "post-verify":
		rep := rill.HostPostVerify(root)
		if rep.OK {
			return writeJSONOut(rep, "postVerify=ok")
		}
		rc := writeJSONOut(rep, "postVerify=failed reasons="+strings.Join(rep.Reasons, "; "))
		if !cfg.json {
			return 1
		}
		return rc
	case "reload-manager":
		if rc := rillRequireWrite(opts, cfg, args); rc != 0 {
			return rc
		}
		code, out := rill.ReloadManager(func(name string, argv ...string) (int, string) {
			res, err := rillRun(ctx, host.ExecSpec{Path: name, Args: argv, Timeout: 30 * time.Second})
			if err != nil {
				return 127, err.Error()
			}
			return res.ExitCode, strings.TrimSpace(res.Stdout + "\n" + res.Stderr)
		})
		if code != 0 {
			return fail(opts, cfg, fmt.Errorf("manager reload failed: %s", out))
		}
		return writeJSONOut(map[string]any{"schemaVersion": 1, "reloaded": true}, "manager=reloaded")
	case "sync-helpers":
		if rc := rillRequireWrite(opts, cfg, args); rc != 0 {
			return rc
		}
		rep, err := rill.SyncHelpers(root, flagValue(args, "--src"))
		if err != nil {
			return fail(opts, cfg, err)
		}
		if len(rep.Reasons) > 0 {
			rc := writeJSONOut(rep, "syncHelpers=failed "+strings.Join(rep.Reasons, "; "))
			if !cfg.json {
				return 1
			}
			return rc
		}
		return writeJSONOut(rep, fmt.Sprintf("syncHelpers=ok synced=%d unchanged=%d", len(rep.Synced), len(rep.Unchanged)))
	case "candidate-guard":
		file := flagValue(args, "--file")
		if file == "" {
			return fail(opts, cfg, &change.UsageError{Msg: "usage: idleleo rill candidate-guard --file <script>"})
		}
		rep := rill.CandidateGuard(file)
		if cfg.json {
			rc := writeJSON(opts, rep)
			if rc != 0 {
				return rc
			}
		} else {
			fmt.Fprintf(opts.Out, "candidateGuard=ok stage=%s capability=%s sha256=%s\n", rep.Stage, rep.Capability, rep.SHA256)
			if !rep.OK {
				fmt.Fprintf(opts.Err, "candidateGuard=failed stage=%s reasons=%s\n", rep.Stage, strings.Join(rep.Reasons, "; "))
			}
		}
		if !rep.OK {
			return 1
		}
		return 0
	case "reconcile":
		rep, err := rill.ReconcileRelease(root, flagValue(args, "--channel"), flagValue(args, "--installed"), flagValue(args, "--candidate"))
		if err != nil {
			return fail(opts, cfg, &change.UsageError{Msg: err.Error()})
		}
		return writeJSONOut(rep, fmt.Sprintf("reconcile=%s channel=%s installed=%s candidate=%s", rep.Action, rep.Channel, rep.Installed, rep.Candidate))
	case "reconfigure":
		action := flagValue(args, "--action")
		if action == "" && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			action = args[0]
		}
		if action != "enter" && action != "leave" {
			return fail(opts, cfg, &change.UsageError{Msg: "usage: idleleo rill reconfigure enter|leave [--force]"})
		}
		if rc := rillRequireWrite(opts, cfg, args); rc != 0 {
			return rc
		}
		var rep rill.ReconfigureReport
		var err error
		if action == "enter" {
			rep, err = rill.ReconfigureEnter(root)
		} else {
			rep, err = rill.ReconfigureLeave(root, hasFlag(args, "--force"))
		}
		if err != nil {
			return fail(opts, cfg, err)
		}
		return writeJSONOut(rep, fmt.Sprintf("reconfigure=%s priorMode=%s mode=%s restored=%t", rep.Action, rep.PriorMode, rep.Mode, rep.Restored))
	case "download-candidate":
		if rc := rillRequireWrite(opts, cfg, args); rc != 0 {
			return rc
		}
		url := flagValue(args, "--url")
		want := flagValue(args, "--sha256")
		fetch := func(u string) ([]byte, error) {
			client := &http.Client{Timeout: 60 * time.Second}
			resp, err := client.Get(u)
			if err != nil {
				return nil, err
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return nil, fmt.Errorf("http status %d", resp.StatusCode)
			}
			return io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		}
		rep := rill.DownloadCandidate(root, url, want, fetch)
		if !rep.OK {
			_ = rill.LogCandidateFailure(root, rep.Stage, rep.Error)
			return fail(opts, cfg, fmt.Errorf("download candidate: %s", rep.Error))
		}
		return writeJSONOut(rep, fmt.Sprintf("candidate=%s sha256=%s", rep.Path, rep.SHA256))
	case "replace-candidate":
		if rc := rillRequireWrite(opts, cfg, args); rc != 0 {
			return rc
		}
		ok, err := rill.ReplaceCandidate(flagValue(args, "--main"), flagValue(args, "--candidate"))
		if err != nil {
			_ = rill.LogCandidateFailure(root, "replace", err.Error())
			return fail(opts, cfg, err)
		}
		return writeJSONOut(map[string]any{"schemaVersion": 1, "replaced": ok}, "replaced=true")
	case "refresh-main":
		if rc := rillRequireWrite(opts, cfg, args); rc != 0 {
			return rc
		}
		rep := rill.RefreshMain(root, flagValue(args, "--main"), flagValue(args, "--src"))
		if !rep.OK {
			return fail(opts, cfg, fmt.Errorf("refresh main: %s", rep.Error))
		}
		return writeJSONOut(rep, fmt.Sprintf("main=%s backup=%s", rep.MainPath, rep.BackupPath))
	case "units":
		action := flagValue(args, "--action")
		if action == "" && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			action = args[0]
		}
		if action == "" {
			action = "ensure"
		}
		if action != "ensure" {
			return fail(opts, cfg, &change.UsageError{Msg: "usage: idleleo rill units [ensure] --payload <dir>"})
		}
		if rc := rillRequireWrite(opts, cfg, args); rc != 0 {
			return rc
		}
		payload := flagValue(args, "--payload")
		if payload == "" {
			payload = rillPayloadDir()
		}
		units, err := rill.EnsureRillUnits(root, payload)
		if err != nil {
			return fail(opts, cfg, err)
		}
		if cfg.json {
			return writeJSON(opts, map[string]any{"schemaVersion": 1, "ok": true, "units": units})
		}
		for name, digest := range units {
			fmt.Fprintf(opts.Out, "unit=%s sha256=%s\n", name, digest)
		}
		return 0
	case "candidate-failure":
		reason := flagValue(args, "--reason")
		stage := flagValue(args, "--stage")
		if stage == "" {
			stage = "manual"
		}
		if err := rill.LogCandidateFailure(root, stage, reason); err != nil {
			return fail(opts, cfg, err)
		}
		return writeJSONOut(map[string]any{"schemaVersion": 1, "logged": true}, "candidateFailure=logged")
	default:
		return usage(opts, cfg.lang, "cli.help.rill")
	}
}

// rillPayloadDir locates the repository-relative rill_payload directory when
// running from a checkout; installed binaries pass --payload explicitly.
func rillPayloadDir() string {
	candidates := []string{"rill_payload", "../rill_payload", "../../rill_payload"}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, exe+"/../rill_payload")
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && info.IsDir() {
			return c
		}
	}
	return "rill_payload"
}
