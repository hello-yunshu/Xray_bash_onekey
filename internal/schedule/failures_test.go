package schedule

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestComponentFailuresPersistPerComponentAndStatus(t *testing.T) {
	root := sandbox(t)
	write(t, root, ConfigRel, `{"schemaVersion":1,"intervalSeconds":3600,"jobs":["auto-update"]}`, 0o600)

	r1, err := RecordComponentFailure(root, "xray", "26.10.1", "digest mismatch", "2026-12-22T01:00:00Z", "idleleo update xray --manifest X")
	if err != nil {
		t.Fatal(err)
	}
	if r1.Attempts != 1 || r1.RetryHint == "" || r1.ManualRetry == "" {
		t.Fatalf("first record=%+v", r1)
	}
	r2, err := RecordComponentFailure(root, "xray", "26.10.1", "digest mismatch again", "2026-12-22T02:00:00Z", "idleleo update xray --manifest X")
	if err != nil {
		t.Fatal(err)
	}
	if r2.Attempts != 2 || r2.FirstFailedAt != "2026-12-22T01:00:00Z" {
		t.Fatalf("second record=%+v", r2)
	}
	if _, err := RecordComponentFailure(root, "nginx", "2026.10.15", "health failed", "2026-12-22T02:00:00Z", "idleleo update nginx --manifest Y"); err != nil {
		t.Fatal(err)
	}
	if _, err := RecordComponentFailure(root, "../evil", "", "x", "now", "x"); err == nil {
		t.Fatal("invalid component name accepted")
	}
	for _, component := range []string{"xray", "nginx"} {
		p := filepath.Join(root, ComponentFailuresDirRel, component+".json")
		st, err := os.Stat(p)
		if err != nil {
			t.Fatalf("missing %s: %v", p, err)
		}
		if st.Mode().Perm() != 0o640 {
			t.Fatalf("%s mode=%o want 640", p, st.Mode().Perm())
		}
	}
	list, err := ComponentFailures(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Component != "nginx" || list[1].Component != "xray" {
		t.Fatalf("failures=%+v", list)
	}
	status, err := Status(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(status.ComponentFailures) != 2 || status.ComponentFailuresUnreadable {
		t.Fatalf("status failure records=%+v unreadable=%v", status.ComponentFailures, status.ComponentFailuresUnreadable)
	}
	lines := strings.Join(status.SummaryLines(), "\n")
	for _, want := range []string{"component-failure=nginx", "component-failure=xray", "hint=", "manual="} {
		if !strings.Contains(lines, want) {
			t.Fatalf("status summary missing %q:\n%s", want, lines)
		}
	}
	// JSON contract carries the per-component records.
	b, _ := json.Marshal(status)
	if !strings.Contains(string(b), `"componentFailures"`) {
		t.Fatalf("status JSON missing componentFailures: %s", b)
	}
	if err := ClearComponentFailure(root, "xray"); err != nil {
		t.Fatal(err)
	}
	list, _ = ComponentFailures(root)
	if len(list) != 1 || list[0].Component != "nginx" {
		t.Fatalf("after clear=%+v", list)
	}
	if err := ClearComponentFailure(root, "nginx"); err != nil {
		t.Fatal(err)
	}
	list, _ = ComponentFailures(root)
	if len(list) != 0 {
		t.Fatalf("after clearing all=%+v", list)
	}
}
