package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestXrayGenerateForceGuardsNginxAndFragmentOutputs(t *testing.T) {
	root := t.TempDir()
	out := filepath.Join(root, "config.json")
	nginxOut := filepath.Join(root, "site.conf")
	fragments := filepath.Join(root, "fragments")
	if err := os.WriteFile(nginxOut, []byte("USER-NGINX-CONTENT\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(fragments, 0o755); err != nil {
		t.Fatal(err)
	}
	fragmentPath := filepath.Join(fragments, "01-xray-80.conf")
	if err := os.WriteFile(fragmentPath, []byte("USER-FRAGMENT\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	base := []string{"--root", root, "--lang", "en", "xray", "generate",
		"--mode", "tls", "--transport", "ws", "--domain", "example.com",
		"--out", out, "--nginx-out", nginxOut, "--fragments-out", fragments}

	for _, extra := range [][]string{{}, {"--force"}} {
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), append(append([]string{}, base...), extra...),
			Options{In: strings.NewReader(""), Out: &stdout, Err: &stderr})
		if len(extra) == 0 {
			if code == 0 {
				t.Fatalf("generate without --force succeeded; stdout=%q", stdout.String())
			}
			if !strings.Contains(stderr.String(), "refusing to overwrite existing file") {
				t.Fatalf("missing overwrite refusal: %q", stderr.String())
			}
			for _, p := range []string{out, nginxOut, fragmentPath} {
				if _, err := os.Stat(p); p == out && err == nil {
					t.Fatal("--out was written even though preflight refused")
				}
			}
			if body, _ := os.ReadFile(nginxOut); string(body) != "USER-NGINX-CONTENT\n" {
				t.Fatalf("existing nginx output was overwritten: %q", body)
			}
			if body, _ := os.ReadFile(fragmentPath); string(body) != "USER-FRAGMENT\n" {
				t.Fatalf("existing fragment was overwritten: %q", body)
			}
			continue
		}
		if code != 0 {
			t.Fatalf("generate --force exit=%d stderr=%q", code, stderr.String())
		}
		body, err := os.ReadFile(nginxOut)
		if err != nil || !strings.Contains(string(body), "Managed by Xray_bash_onekey") {
			t.Fatalf("nginx output was not regenerated: %q err=%v", body, err)
		}
		if body, _ := os.ReadFile(fragmentPath); string(body) == "USER-FRAGMENT\n" {
			t.Fatal("fragment output was not regenerated with --force")
		}
	}
}
