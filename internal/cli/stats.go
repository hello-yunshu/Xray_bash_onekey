package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

// statsQuery is the external query seam; tests replace it so the formatting and
// zero-counter contract do not need an installed Xray binary.
var statsQuery = host.Run

// statsCommand implements the `--stats` replacement. Queries default to
// reset=false; `--reset --yes` explicitly clears counters through the same
// Xray StatsService call the legacy `--stats-reset` path used.
func statsCommand(ctx context.Context, opts Options, cfg config, args []string) int {
	if rc, ok := checkFlags(opts, cfg, args, "stats"); ok && rc != 0 {
		return rc
	}
	cfg.json = cfg.json || hasFlag(args, "--json")
	if len(args) > 0 {
		switch args[0] {
		case "enable", "disable", "repair-listen":
			return statsSetCommand(ctx, opts, cfg, args[0], args[1:])
		case "reset":
			return statsResetCommand(ctx, opts, cfg, args[1:])
		}
	}
	reset := hasFlag(args, "--reset")
	yes := hasFlag(args, "--yes")
	watch := hasFlag(args, "--watch")
	if watch && reset {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.stats.usage.resetWatch"))
		return 2
	}
	if yes && !reset {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.stats.usage.yesReset"))
		return 2
	}
	if !watch && (flagValue(args, "--interval") != "" || flagValue(args, "--samples") != "") {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.stats.usage.watch"))
		return 2
	}
	// The legacy `--stats` flag required root; keeping the same exit code and
	// boundary avoids silently widening what a non-root caller can query on a
	// real installation.
	if cfg.root == "/" && os.Geteuid() != 0 {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.stats.notroot"))
		return 5
	}
	timeout := 30 * time.Second
	if v := flagValue(args, "--timeout"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.stats.badTimeout"))
			return 2
		}
		timeout = d
	}
	paths, err := host.NewPaths(cfg.root)
	if err != nil {
		return fail(opts, cfg, err)
	}
	rel := paths.RuntimeConfig()
	if v := flagValue(args, "--path"); v != "" {
		// --path follows the same rule as every other read-only override: it is
		// relative to --root, never an absolute host path, and ".." is refused.
		rel = v
	}
	cfgPath, err := paths.Join(rel, false)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "stats.configUnavailable", filepath.Join(cfg.root, filepath.Clean(rel))))
			return 3
		}
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.stats.usage.path", err))
		return 2
	}
	b, err := os.ReadFile(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "stats.configUnavailable", cfgPath))
			return 3
		}
		fmt.Fprint(opts.Err, err.Error()+"\n")
		return 1
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.stats.runtimejson"))
		return 3
	}
	server := statsListen(doc)
	if server == "" {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.stats.nolisten"))
		return 3
	}
	pattern := flagValue(args, "--pattern")
	if pattern == "" {
		pattern = "inbound>>>"
	}
	if reset && !yes {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.stats.resetConfirm"))
		return 1
	}
	if watch {
		interval := 5 * time.Second
		if raw := flagValue(args, "--interval"); raw != "" {
			d, parseErr := time.ParseDuration(raw)
			if parseErr != nil || d < 250*time.Millisecond || d > 5*time.Minute {
				fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.stats.usage.interval"))
				return 2
			}
			interval = d
		}
		samples := 3
		if raw := flagValue(args, "--samples"); raw != "" {
			n, parseErr := strconv.Atoi(raw)
			if parseErr != nil || n < 2 || n > 120 {
				fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.stats.usage.samples"))
				return 2
			}
			samples = n
		}
		return watchStats(ctx, opts, cfg, server, pattern, timeout, interval, samples)
	}
	if reset {
		res, err := statsQuery(ctx, host.ExecSpec{
			Path:    "xray",
			Args:    []string{"api", "statsquery", "--server=" + server, "-pattern", pattern, "-reset=true"},
			Timeout: timeout,
		})
		if err != nil {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.stats.failed", err.Error()))
			return 8
		}
		if res.ExitCode != 0 {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.stats.failedExit", res.ExitCode, strings.TrimSpace(res.Stderr)))
			return 8
		}
		var cleared map[string]json.RawMessage
		if err := json.Unmarshal([]byte(res.Stdout), &cleared); err != nil {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.stats.badjson"))
			return 8
		}
	}
	res, err := statsQuery(ctx, host.ExecSpec{
		Path:    "xray",
		Args:    []string{"api", "statsquery", "--server=" + server, "-pattern", pattern, "-reset=false"},
		Timeout: timeout,
	})
	if err != nil {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.stats.failed", err.Error()))
		return 8
	}
	if res.ExitCode != 0 {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.stats.failedExit", res.ExitCode, strings.TrimSpace(res.Stderr)))
		return 8
	}
	if cfg.json {
		var parsed map[string]json.RawMessage
		if err := json.Unmarshal([]byte(res.Stdout), &parsed); err != nil {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.stats.badjson"))
			return 8
		}
		if reset {
			if parsed == nil {
				parsed = map[string]json.RawMessage{}
			}
			if _, ok := parsed["stat"]; !ok {
				parsed["stat"] = json.RawMessage("[]")
			}
			parsed["reset"] = json.RawMessage("true")
		}
		return writeJSON(opts, parsed)
	}
	if reset {
		fmt.Fprintln(opts.Out, "reset=true")
	}
	var out struct {
		Stat []struct {
			Name  string `json:"name"`
			Value any    `json:"value"`
		} `json:"stat"`
	}
	if err := json.Unmarshal([]byte(res.Stdout), &out); err != nil {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.stats.badjson"))
		return 8
	}
	if len(out.Stat) == 0 {
		fmt.Fprintf(opts.Out, "server=%s stats=empty\n", server)
		return 0
	}
	for _, s := range out.Stat {
		fmt.Fprintf(opts.Out, "%s=%v\n", s.Name, statsValue(s.Value))
	}
	return 0
}

// statsValue reports an absent counter as 0. Xray omits the protobuf `value`
// field when a counter is zero, so the decoded interface is nil and the human
// output printed "<nil>" (the watch JSON printed null) instead of 0.
func statsValue(value any) any {
	if value == nil {
		return float64(0)
	}
	return value
}

type statsWatchPoint struct {
	Name         string   `json:"name"`
	Value        any      `json:"value"`
	BytesPerSec  *float64 `json:"bytesPerSecond,omitempty"`
	CounterReset bool     `json:"counterReset,omitempty"`
}

type statsWatchSample struct {
	At    string            `json:"at"`
	Stats []statsWatchPoint `json:"stats"`
}

// watchStats samples Xray's own monotonic byte counters. It is deliberately
// bounded: operators get per-inbound rates without iftop's packet visibility,
// raw destination addresses, optional package dependency, or an infinite CLI.
func watchStats(ctx context.Context, opts Options, cfg config, server, pattern string, timeout, interval time.Duration, samples int) int {
	var out []statsWatchSample
	previous := map[string]float64{}
	var previousAt time.Time
	for i := 0; i < samples; i++ {
		started := time.Now()
		res, err := statsQuery(ctx, host.ExecSpec{
			Path:    "xray",
			Args:    []string{"api", "statsquery", "--server=" + server, "-pattern", pattern, "-reset=false"},
			Timeout: timeout,
		})
		if err != nil {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.stats.failed", err.Error()))
			return 8
		}
		if res.ExitCode != 0 {
			fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.stats.failedExit", res.ExitCode, strings.TrimSpace(res.Stderr)))
			return 8
		}
		var response struct {
			Stat []struct {
				Name  string `json:"name"`
				Value any    `json:"value"`
			} `json:"stat"`
		}
		if err := json.Unmarshal([]byte(res.Stdout), &response); err != nil {
			fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.stats.badjson"))
			return 8
		}
		at := time.Now().UTC()
		point := statsWatchSample{At: at.Format(time.RFC3339Nano), Stats: make([]statsWatchPoint, 0, len(response.Stat))}
		elapsed := at.Sub(previousAt).Seconds()
		for _, stat := range response.Stat {
			item := statsWatchPoint{Name: stat.Name, Value: statsValue(stat.Value)}
			if i > 0 {
				if value, ok := counterValue(stat.Value); ok {
					if old, exists := previous[stat.Name]; exists && value >= old && elapsed > 0 {
						rate := (value - old) / elapsed
						item.BytesPerSec = &rate
					} else if exists && value < old {
						item.CounterReset = true
					}
				}
			}
			point.Stats = append(point.Stats, item)
		}
		out = append(out, point)
		previous = make(map[string]float64, len(response.Stat))
		for _, stat := range response.Stat {
			if value, ok := counterValue(stat.Value); ok {
				previous[stat.Name] = value
			}
		}
		previousAt = at
		if i+1 < samples {
			wait := interval - time.Since(started)
			if wait <= 0 {
				continue
			}
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				if !timer.Stop() {
					<-timer.C
				}
				fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.stats.watchInterrupted"))
				return 8
			case <-timer.C:
			}
		}
	}
	if cfg.json {
		return writeJSON(opts, out)
	}
	for i, sample := range out {
		fmt.Fprintf(opts.Out, "sample=%d/%d at=%s\n", i+1, len(out), sample.At)
		if len(sample.Stats) == 0 {
			fmt.Fprintln(opts.Out, "stats=empty")
		}
		for _, stat := range sample.Stats {
			if stat.BytesPerSec != nil {
				fmt.Fprintf(opts.Out, "%s=%v rate=%.2f B/s\n", stat.Name, stat.Value, *stat.BytesPerSec)
			} else if stat.CounterReset {
				fmt.Fprintf(opts.Out, "%s=%v rate=unavailable counter-reset=true\n", stat.Name, stat.Value)
			} else {
				fmt.Fprintf(opts.Out, "%s=%v\n", stat.Name, stat.Value)
			}
		}
	}
	return 0
}

func counterValue(value any) (float64, bool) {
	switch n := value.(type) {
	case float64:
		return n, n >= 0
	case json.Number:
		v, err := n.Float64()
		return v, err == nil && v >= 0
	case string:
		v, err := strconv.ParseFloat(n, 64)
		return v, err == nil && v >= 0
	default:
		return 0, false
	}
}

func statsListen(doc map[string]any) string {
	api, _ := doc["api"].(map[string]any)
	if api != nil {
		if s := listenValue(api["listen"]); s != "" {
			return s
		}
		// `api enable` models the API as an inbound tagged "api" (the form the
		// Bash installer also writes) instead of using api.listen. Xray accepts
		// both, so resolve the tagged inbound before refusing to query.
		if tag, _ := api["tag"].(string); tag != "" {
			if s := inboundListen(doc, tag); s != "" {
				return s
			}
		}
	}
	return inboundListen(doc, "api")
}

func listenValue(v any) string {
	switch s := v.(type) {
	case string:
		return s
	case []any:
		for _, item := range s {
			if str, ok := item.(string); ok && str != "" {
				return str
			}
		}
	}
	return ""
}

func inboundListen(doc map[string]any, tag string) string {
	inbounds, _ := doc["inbounds"].([]any)
	for _, raw := range inbounds {
		inbound, _ := raw.(map[string]any)
		if inbound == nil {
			continue
		}
		if t, _ := inbound["tag"].(string); t != tag {
			continue
		}
		port, _ := inbound["port"].(float64)
		if port <= 0 {
			return ""
		}
		host, _ := inbound["listen"].(string)
		if host == "" || host == "0.0.0.0" || host == "::" {
			host = "127.0.0.1"
		}
		return net.JoinHostPort(host, strconv.Itoa(int(port)))
	}
	return ""
}
