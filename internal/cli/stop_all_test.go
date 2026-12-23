package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/service"
)

func TestStopAllWithAggregatesEveryManagedUnitAndFailures(t *testing.T) {
	var seen []string
	apply := func(_ context.Context, _ string, action service.Action, unit string) (service.ActionReport, error) {
		seen = append(seen, unit)
		if action != service.ActionStop {
			t.Fatalf("action = %s, want stop", action)
		}
		if unit == "nginx" {
			return service.ActionReport{}, errors.New("boom")
		}
		return service.ActionReport{Unit: unit, Action: "stop", ExitCode: 0}, nil
	}
	var out bytes.Buffer
	rc := stopAllWith(context.Background(), Options{Out: &out}, config{root: "/", lang: "en"}, service.Units, apply)
	if rc != 1 {
		t.Fatalf("rc = %d, want 1 on partial failure", rc)
	}
	if len(seen) != len(service.Units) {
		t.Fatalf("visited %v, want all units %v", seen, service.Units)
	}
	if !strings.Contains(out.String(), "nginx stop exit=1") || !strings.Contains(out.String(), "xray stop exit=0") {
		t.Fatalf("unexpected report: %s", out.String())
	}
	rc = stopAllWith(context.Background(), Options{Out: &out}, config{root: "/", lang: "en"}, service.Units, func(_ context.Context, _ string, _ service.Action, unit string) (service.ActionReport, error) {
		return service.ActionReport{Unit: unit, Action: "stop", ExitCode: 0}, nil
	})
	if rc != 0 {
		t.Fatalf("rc = %d, want 0 when every unit stops", rc)
	}
}
