package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
)

func TestStatsListen(t *testing.T) {
	tests := []struct {
		name string
		doc  map[string]any
		want string
	}{
		{
			name: "api.listen string",
			doc: map[string]any{
				"api": map[string]any{"listen": "127.0.0.1:10085"},
			},
			want: "127.0.0.1:10085",
		},
		{
			name: "api.listen list",
			doc: map[string]any{
				"api": map[string]any{"listen": []any{"127.0.0.1:10086"}},
			},
			want: "127.0.0.1:10086",
		},
		{
			// The form written by `idleleo xray api enable`: no api.listen, the
			// endpoint is the inbound whose tag matches api.tag.
			name: "tagged api inbound",
			doc: map[string]any{
				"api": map[string]any{"tag": "api"},
				"inbounds": []any{
					map[string]any{"tag": "vless", "listen": "0.0.0.0", "port": float64(443)},
					map[string]any{"tag": "api", "listen": "127.0.0.1", "port": float64(10085)},
				},
			},
			want: "127.0.0.1:10085",
		},
		{
			name: "fallback to conventional api tag",
			doc: map[string]any{
				"inbounds": []any{
					map[string]any{"tag": "api", "port": float64(10086)},
				},
			},
			want: "127.0.0.1:10086",
		},
		{
			name: "wildcard inbound uses loopback",
			doc: map[string]any{
				"api": map[string]any{"tag": "api"},
				"inbounds": []any{
					map[string]any{"tag": "api", "listen": "0.0.0.0", "port": float64(10087)},
				},
			},
			want: "127.0.0.1:10087",
		},
		{
			name: "not configured",
			doc: map[string]any{
				"api": map[string]any{"tag": "api"},
			},
			want: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := statsListen(tt.doc); got != tt.want {
				t.Fatalf("statsListen() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestStatsResetRequiresConfirmationAndRejectsWatch(t *testing.T) {
	root := t.TempDir()
	confDir := filepath.Join(root, "etc", "idleleo", "conf", "xray")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "config.json"), []byte(`{"api":{"listen":"127.0.0.1:10085"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	previous := statsQuery
	t.Cleanup(func() { statsQuery = previous })
	calls := 0
	statsQuery = func(context.Context, host.ExecSpec) (host.ExecResult, error) {
		calls++
		return host.ExecResult{Stdout: `{"stat":[]}`}, nil
	}

	var out, errOut bytes.Buffer
	rc := Run(context.Background(), []string{"--root", root, "--lang", "en", "stats", "--reset"}, Options{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if rc != 1 {
		t.Fatalf("reset without --yes rc=%d stderr=%s want 1", rc, errOut.String())
	}
	if calls != 0 {
		t.Fatalf("reset without --yes issued %d stats query calls, want 0", calls)
	}
	if !strings.Contains(errOut.String(), "--yes") {
		t.Fatalf("confirmation message does not explain --yes: %q", errOut.String())
	}

	for _, args := range [][]string{
		{"stats", "--reset", "--watch"},
		{"stats", "--yes"},
		{"stats", "--reset", "--yes", "--watch"},
	} {
		out.Reset()
		errOut.Reset()
		rc = Run(context.Background(), append([]string{"--root", root, "--lang", "en"}, args...), Options{In: strings.NewReader(""), Out: &out, Err: &errOut})
		if rc != 2 {
			t.Fatalf("%v rc=%d stderr=%s want 2", args, rc, errOut.String())
		}
	}
	if calls != 0 {
		t.Fatalf("invalid reset invocations issued %d stats query calls, want 0", calls)
	}
}

func TestStatsResetQueriesResetThenReportsPostResetCounters(t *testing.T) {
	root := t.TempDir()
	confDir := filepath.Join(root, "etc", "idleleo", "conf", "xray")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "config.json"), []byte(`{"api":{"listen":"127.0.0.1:10085"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	previous := statsQuery
	t.Cleanup(func() { statsQuery = previous })
	var calls [][]string
	statsQuery = func(_ context.Context, spec host.ExecSpec) (host.ExecResult, error) {
		calls = append(calls, append([]string{}, spec.Args...))
		if strings.Contains(strings.Join(spec.Args, " "), "-reset=true") {
			return host.ExecResult{Stdout: `{"stat":[{"name":"inbound>>>vless>>>traffic>>>uplink","value":4096}]}`}, nil
		}
		return host.ExecResult{Stdout: `{"stat":[{"name":"inbound>>>vless>>>traffic>>>uplink"}]}`}, nil
	}

	var out, errOut bytes.Buffer
	rc := Run(context.Background(), []string{"--root", root, "--lang", "en", "stats", "--reset", "--yes"}, Options{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if rc != 0 {
		t.Fatalf("rc=%d stderr=%s", rc, errOut.String())
	}
	if len(calls) != 2 {
		t.Fatalf("stats reset made %d calls, want 2: %v", len(calls), calls)
	}
	if !strings.Contains(strings.Join(calls[0], " "), "-reset=true") || !strings.Contains(strings.Join(calls[1], " "), "-reset=false") {
		t.Fatalf("unexpected stats query order: %v", calls)
	}
	if !strings.Contains(out.String(), "reset=true") || !strings.Contains(out.String(), "inbound>>>vless>>>traffic>>>uplink=0") {
		t.Fatalf("reset output missing marker or post-reset counter: %q", out.String())
	}

	out.Reset()
	errOut.Reset()
	calls = nil
	rc = Run(context.Background(), []string{"--root", root, "--lang", "en", "stats", "--reset", "--yes", "--json", "--pattern", "inbound>>>vless"}, Options{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if rc != 0 {
		t.Fatalf("json rc=%d stderr=%s", rc, errOut.String())
	}
	if len(calls) != 2 || !strings.Contains(strings.Join(calls[0], " "), "inbound>>>vless") {
		t.Fatalf("unexpected reset json calls: %v", calls)
	}
	var got map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("reset JSON is not valid: %v\n%s", err, out.String())
	}
	if got["reset"] != true {
		t.Fatalf("reset JSON reset = %v, want true", got["reset"])
	}
	if _, ok := got["stat"]; !ok {
		t.Fatalf("reset JSON missing stat array: %s", out.String())
	}
}

func TestStatsResetFailsWithoutSecondQueryWhenResetFails(t *testing.T) {
	root := t.TempDir()
	confDir := filepath.Join(root, "etc", "idleleo", "conf", "xray")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "config.json"), []byte(`{"api":{"listen":"127.0.0.1:10085"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	previous := statsQuery
	t.Cleanup(func() { statsQuery = previous })
	calls := 0
	statsQuery = func(context.Context, host.ExecSpec) (host.ExecResult, error) {
		calls++
		return host.ExecResult{ExitCode: 1, Stderr: "api unreachable"}, nil
	}
	var out, errOut bytes.Buffer
	rc := Run(context.Background(), []string{"--root", root, "--lang", "en", "stats", "--reset", "--yes"}, Options{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if rc != 8 {
		t.Fatalf("rc=%d stderr=%s want 8", rc, errOut.String())
	}
	if calls != 1 {
		t.Fatalf("failed reset issued %d calls, want 1", calls)
	}
}

func TestCounterValue(t *testing.T) {
	tests := []struct {
		name  string
		value any
		want  float64
		ok    bool
	}{
		{name: "json number", value: float64(123), want: 123, ok: true},
		{name: "decimal string", value: "456", want: 456, ok: true},
		{name: "json number token", value: json.Number("789"), want: 789, ok: true},
		{name: "negative", value: float64(-1), ok: false},
		{name: "non numeric", value: "unknown", ok: false},
		{name: "other type", value: true, ok: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := counterValue(tt.value)
			if ok != tt.ok || (ok && got != tt.want) {
				t.Fatalf("counterValue(%v) = (%v, %t), want (%v, %t)", tt.value, got, ok, tt.want, tt.ok)
			}
		})
	}
}

// TestStatsZeroCounterPrintsZero guards the Round159 defect: Xray omits the
// protobuf value for a zero counter, and the human output printed "<nil>".
func TestStatsZeroCounterPrintsZero(t *testing.T) {
	root := t.TempDir()
	confDir := filepath.Join(root, "etc", "idleleo", "conf", "xray")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	conf := []byte(`{"api":{"listen":"127.0.0.1:10085"},"inbounds":[]}`)
	if err := os.WriteFile(filepath.Join(confDir, "config.json"), conf, 0o600); err != nil {
		t.Fatal(err)
	}
	previous := statsQuery
	t.Cleanup(func() { statsQuery = previous })
	statsQuery = func(context.Context, host.ExecSpec) (host.ExecResult, error) {
		return host.ExecResult{Stdout: `{"stat":[{"name":"inbound>>>vless>>>traffic>>>uplink"}]}`}, nil
	}

	var out, errOut bytes.Buffer
	rc := Run(context.Background(), []string{"--root", root, "--lang", "en", "stats"}, Options{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if rc != 0 {
		t.Fatalf("rc=%d stderr=%s", rc, errOut.String())
	}
	if strings.Contains(out.String(), "<nil>") {
		t.Fatalf("zero counter printed a nil value: %q", out.String())
	}
	if !strings.Contains(out.String(), "inbound>>>vless>>>traffic>>>uplink=0") {
		t.Fatalf("zero counter was not reported as 0: %q", out.String())
	}
}

// TestStatsWatchJSONReportsZeroCounters guards the machine-readable half of the
// zero-counter defect: the watch JSON used to print null for a counter Xray
// omits, so a monitor parsing it saw "unknown" instead of 0.
func TestStatsWatchJSONReportsZeroCounters(t *testing.T) {
	root := t.TempDir()
	confDir := filepath.Join(root, "etc", "idleleo", "conf", "xray")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	conf := []byte(`{"api":{"listen":"127.0.0.1:10085"},"inbounds":[]}`)
	if err := os.WriteFile(filepath.Join(confDir, "config.json"), conf, 0o600); err != nil {
		t.Fatal(err)
	}
	previous := statsQuery
	t.Cleanup(func() { statsQuery = previous })
	statsQuery = func(context.Context, host.ExecSpec) (host.ExecResult, error) {
		return host.ExecResult{Stdout: `{"stat":[{"name":"inbound>>>vless>>>traffic>>>uplink"},{"name":"inbound>>>vless>>>traffic>>>downlink"}]}`}, nil
	}

	var out, errOut bytes.Buffer
	rc := Run(context.Background(), []string{"--root", root, "--lang", "en", "stats",
		"--watch", "--json", "--samples", "2", "--interval", "250ms"}, Options{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if rc != 0 {
		t.Fatalf("rc=%d stderr=%s", rc, errOut.String())
	}
	if strings.Contains(out.String(), "null") {
		t.Fatalf("watch JSON printed a null counter: %s", out.String())
	}
	var samples []struct {
		Stats []struct {
			Name  string `json:"name"`
			Value any    `json:"value"`
		} `json:"stats"`
	}
	if err := json.Unmarshal(out.Bytes(), &samples); err != nil {
		t.Fatalf("watch output is not JSON: %v\n%s", err, out.String())
	}
	if len(samples) != 2 || len(samples[0].Stats) != 2 {
		t.Fatalf("watch samples = %+v", samples)
	}
	for i, sample := range samples {
		for _, stat := range sample.Stats {
			if value, ok := stat.Value.(float64); !ok || value != 0 {
				t.Fatalf("sample %d %s value = %v, want 0", i, stat.Name, stat.Value)
			}
		}
	}
}
