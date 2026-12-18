package release

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// repoRoot resolves the checkout root from this test file so the guard works
// from any working directory.
func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve test file location")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

// TestNoUnsignedManifestInReleaseInputPath keeps an unsigned manifest out of the
// repository paths a publisher could mistake for a release input. The publish
// workflow builds and signs its manifest inside $RUNNER_TEMP, so any
// manifest.json under assets/ is either stale or an error.
func TestNoUnsignedManifestInReleaseInputPath(t *testing.T) {
	root := repoRoot(t)
	assets := filepath.Join(root, "assets")
	var found []string
	err := filepath.WalkDir(assets, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || d.Name() != "manifest.json" {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			rel = path
		}
		found = append(found, rel)
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		t.Fatalf("walk assets: %v", err)
	}
	for _, rel := range found {
		raw, readErr := os.ReadFile(filepath.Join(root, rel))
		if readErr != nil {
			t.Fatalf("read %s: %v", rel, readErr)
		}
		// A signed manifest may stay; an unsigned one must not.
		if err := VerifyManifest(raw); err != nil {
			t.Errorf("%s has no valid signature (%v); rename it to manifest.unsigned.template.json", rel, err)
		}
	}
}

// TestUnsignedTemplateFailsPreflight pins the negative contract: the preflight
// publisher gate must refuse an unsigned manifest with rc=1, not warn.
func TestUnsignedTemplateFailsPreflight(t *testing.T) {
	root := repoRoot(t)
	template := filepath.Join(root, "assets", "go", "manifest.unsigned.template.json")
	if _, err := os.Stat(template); err != nil {
		t.Fatalf("template manifest missing: %v", err)
	}
	if raw, err := os.ReadFile(template); err == nil {
		if err := VerifyManifest(raw); err == nil {
			t.Fatalf("%s verifies against the release anchor; an unsigned template must not", template)
		}
	}
	for _, tool := range []string{"bash", "jq", "openssl", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("preflight needs %s: %v", tool, err)
		}
	}
	script := filepath.Join(root, "scripts", "preflight_manifest_signature.sh")
	cmd := exec.Command("bash", script, template, filepath.Join(root, "internal", "release", "signature.go"))
	var stderr strings.Builder
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		t.Fatal("preflight accepted an unsigned manifest; it must exit non-zero")
	}
	exit, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("run preflight: %v", err)
	}
	if exit.ExitCode() != 1 {
		t.Fatalf("preflight exit code = %d, want 1", exit.ExitCode())
	}
	if !strings.Contains(stderr.String(), "no signature") {
		t.Fatalf("preflight stderr = %q, want a missing-signature message", stderr.String())
	}
}
