package host

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRedactDiagnosticMasksShareLinksAndGithubTokens(t *testing.T) {
	in := "copy vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls#node\n" +
		"trojan://pass@host:443?pbk=secret\n" +
		"token ghp_0123456789abcdefghijklmnopqrstuvwxyz\n" +
		"pat github_pat_11AAAAAA_0123456789abcdefghijklmnopqrstuvwxyz\n" +
		`"private-key": "abcd" private_key=efgh`
	out := RedactDiagnostic(in)
	for _, banned := range []string{"vless://", "trojan://", "ghp_", "github_pat_", "abcd", "efgh"} {
		if strings.Contains(out, banned) {
			t.Fatalf("redaction leaked %q: %s", banned, out)
		}
	}
	if !strings.Contains(out, "[REDACTED SHARE LINK]") || !strings.Contains(out, "[REDACTED TOKEN]") {
		t.Fatalf("expected redaction markers: %s", out)
	}
}

func TestStripTerminalEscapesRemovesControlSequences(t *testing.T) {
	in := "\x1b[31mred\x1b[0m\x1b]0;title\x07 keep\n\ttab\x08back"
	out := StripTerminalEscapes(in)
	if strings.Contains(out, "\x1b") || strings.Contains(out, "\x07") || strings.Contains(out, "\x08") {
		t.Fatalf("escape survived: %q", out)
	}
	if out != "red keep\n\ttabback" {
		t.Fatalf("unexpected sanitized text: %q", out)
	}
	var buf bytes.Buffer
	if _, err := EchoSafe(&buf, "\x1b[2Juuid=11111111-2222-4333-8444-555555555555"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "\x1b") || strings.Contains(buf.String(), "11111111-2222-4333-8444-555555555555") {
		t.Fatalf("EchoSafe leaked: %q", buf.String())
	}
}

func TestSecureRemoveOverwritesRegularFilesBeforeUnlink(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "nested")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(sub, "secret.conf")
	if err := os.WriteFile(file, []byte("super-secret-value"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Hold an open descriptor to prove the bytes were overwritten before unlink.
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := SecureRemove(sub); err != nil {
		t.Fatalf("SecureRemove: %v", err)
	}
	if _, err := os.Stat(sub); !os.IsNotExist(err) {
		t.Fatalf("nested dir still exists: %v", err)
	}
	buf := make([]byte, 32)
	n, _ := f.ReadAt(buf, 0)
	if n == 0 {
		// Some filesystems may unlink immediately; the path removal is still verified.
		return
	}
	if strings.Contains(string(buf[:n]), "super-secret") {
		t.Fatalf("file content not zeroed: %q", buf[:n])
	}
	if bytes.ContainsRune(buf[:n], 's') && bytes.ContainsRune(buf[:n], 'e') && bytes.ContainsRune(buf[:n], 'c') {
		t.Fatalf("unexpected secret residue: %q", buf[:n])
	}
}

func TestSecureRemoveIgnoresMissingTargets(t *testing.T) {
	if err := SecureRemove(filepath.Join(t.TempDir(), "does-not-exist")); err != nil {
		t.Fatalf("missing target should be ignored: %v", err)
	}
}
