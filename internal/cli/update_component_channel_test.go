package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/componentupdate"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

func TestComponentUpdateChannelCLIStatusAndConfigure(t *testing.T) {
	root := fixture(t)
	markSandbox(t, root)
	code, out, errOut := run(t, "--root", root, "update", "component", "status", "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("initial status rc=%d stderr=%q", code, errOut)
	}
	var status struct {
		Configured  bool   `json:"configured"`
		ManifestURL string `json:"manifestUrl"`
	}
	if err := json.Unmarshal([]byte(out), &status); err != nil || status.Configured {
		t.Fatalf("initial component status = %q, parse err=%v", out, err)
	}

	url := "https://updates.example.invalid/components/manifest.json"
	if err := os.Remove(filepath.Join(root, ".idleleo-phase01-sandbox")); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = run(t, "--root", root, "update", "component", "configure", "--manifest-url", url)
	if code != 2 || errOut == "" {
		t.Fatalf("configure on an unmarked sandbox rc=%d stderr=%q", code, errOut)
	}
	path := filepath.Join(root, componentupdate.ChannelRel)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("rejected configure wrote channel: stat err=%v", err)
	}
	markSandbox(t, root)

	code, _, errOut = run(t, "--root", root, "update", "component", "configure",
		"--manifest-url", url, "--container", "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("configure rc=%d stderr=%q", code, errOut)
	}
	code, out, errOut = run(t, "--root", root, "update", "component", "status", "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("configured status rc=%d stderr=%q", code, errOut)
	}
	if err := json.Unmarshal([]byte(out), &status); err != nil || !status.Configured || status.ManifestURL != url {
		t.Fatalf("configured component status = %q, parse err=%v", out, err)
	}
}

func TestComponentUpdateChannelConfiguredMessageUsesSelectedLanguage(t *testing.T) {
	for _, language := range []string{"zh", "en", "fr", "fa", "ru", "ko"} {
		root := fixture(t)
		markSandbox(t, root)
		code, out, errOut := run(t, "--root", root, "--lang", language,
			"update", "component", "configure", "--manifest-url",
			"https://updates.example.invalid/components/manifest.json", "--container")
		if code != 0 || errOut != "" || out != i18n.T(language, "cli.update.componentConfigured") {
			t.Errorf("%s: code=%d stdout=%q stderr=%q", language, code, out, errOut)
		}
	}
}
