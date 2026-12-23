package xraycfg

import (
	"strings"
	"testing"
)

func TestSetUserEmailRenamesAndRejectsDuplicate(t *testing.T) {
	raw := []byte(`{"inbounds":[{"settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"old@x","flow":"xtls-rprx-vision","level":0},{"id":"22222222-2222-4222-8222-222222222222","email":"other@x","level":0}]}}]}`)
	out, change, err := SetUserEmail(raw, "old@x", "new@x", 0, false)
	if err != nil {
		t.Fatalf("rename: %v", err)
	}
	if change.NoChanges || !strings.Contains(string(out), `"new@x"`) || strings.Contains(string(out), `"old@x"`) {
		t.Fatalf("unexpected rename output: %s %+v", out, change)
	}
	if !strings.Contains(string(out), `"xtls-rprx-vision"`) || !strings.Contains(string(out), `"11111111-1111-4111-8111-111111111111"`) {
		t.Fatalf("uuid/flow must be preserved: %s", out)
	}
	if _, _, err := SetUserEmail(out, "new@x", "other@x", 0, false); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("expected duplicate rejection, got %v", err)
	}
	if _, change2, err := SetUserEmail(out, "new@x", "new@x", 0, false); err != nil || !change2.NoChanges {
		t.Fatalf("same email should be no-op: %+v %v", change2, err)
	}
}
