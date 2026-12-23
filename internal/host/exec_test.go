package host

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestRunTimeoutSurvivesChildHoldingStdout pins the WaitDelay behaviour: a shim
// that forks `sleep` keeps the stdout pipe open, which used to defeat the
// timeout and block until the child exited.
func TestRunTimeoutSurvivesChildHoldingStdout(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "forking-shim")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nsleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	res, err := Run(context.Background(), ExecSpec{Path: bin, Timeout: 200 * time.Millisecond})
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("Run blocked for %s; timeout not enforced", elapsed)
	}
	if err == nil || !res.TimedOut {
		t.Fatalf("err=%v timedOut=%v, want timeout error", err, res.TimedOut)
	}
}

// TestRedactKeepsNginxConfigureArguments proves the redaction pass does not eat
// the diagnostic we depend on in deploy.streamModule.
func TestRedactKeepsNginxConfigureArguments(t *testing.T) {
	in := "nginx version: nginx/1.24.0 (Ubuntu)\n" +
		"built with OpenSSL 3.0.13\n" +
		"configure arguments: --prefix=/usr/share/nginx --with-stream=dynamic " +
		"--with-stream_ssl_module --with-http_ssl_module --user=www-data --pid-path=/run/nginx.pid\n"
	out := redact(in)
	if !strings.Contains(out, "--with-stream=dynamic") {
		t.Fatalf("redaction removed the module marker: %q", out)
	}
}

func TestRedactDiagnosticMasksAuthorizationAndCredentialHeaders(t *testing.T) {
	in := "Authorization: Bearer bearer-secret\n" +
		"proxy-authorization=Basic basic-secret\n" +
		`2026-12-11 request "Authorization": "Bearer json-secret",` + "\n" +
		"api_key=api-secret\n" +
		"Cookie: session=cookie-secret; other=second-cookie-secret\n" +
		"Set-Cookie: session=set-cookie-secret; HttpOnly\n" +
		"client_secret: client-secret-value\n" +
		"normal=kept\n"
	out := RedactDiagnostic(in)
	for _, secret := range []string{"bearer-secret", "basic-secret", "json-secret", "api-secret", "cookie-secret", "second-cookie-secret", "set-cookie-secret", "client-secret-value"} {
		if strings.Contains(out, secret) {
			t.Fatalf("credential %q leaked: %q", secret, out)
		}
	}
	if !strings.Contains(out, "normal=kept") || !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("non-secret field or redaction marker missing: %q", out)
	}
}

func TestRedactProtectsSecretFieldsWithoutMaskingMainPID(t *testing.T) {
	in := "MainPID=1234\nActiveState=active\nclient id=secret-id\n\"privateKey\": \"secret-key\"\nshort_id=abcd\n"
	out := redact(in)
	if !strings.Contains(out, "MainPID=1234") {
		t.Fatalf("redaction masked a non-secret MainPID field: %q", out)
	}
	for _, secret := range []string{"id=[REDACTED]", "privateKey=[REDACTED]", "short_id=[REDACTED]"} {
		if !strings.Contains(out, secret) {
			t.Errorf("redaction did not mask %q: %q", secret, out)
		}
	}
	if strings.Contains(out, "secret-id") || strings.Contains(out, "secret-key") || strings.Contains(out, "abcd") {
		t.Fatalf("secret value leaked after redaction: %q", out)
	}
}

// TestRedactMasksAuthorizationAndCredentialHeaders pins F-03: the narrow redact
// path used by Run() must mask Authorization/Cookie/credential/bearer/UUID
// shapes, not only private-key and password fields.
func TestRedactMasksAuthorizationAndCredentialHeaders(t *testing.T) {
	in := "Authorization: Bearer bearer-secret\n" +
		"proxy-authorization=Basic basic-secret\n" +
		`"Authorization": "Bearer json-secret",` + "\n" +
		"api_key=api-secret\n" +
		"Cookie: session=cookie-secret; other=second-cookie-secret\n" +
		"Set-Cookie: session=set-cookie-secret; HttpOnly\n" +
		"client_secret: client-secret-value\n" +
		"uuid 123e4567-e89b-12d3-a456-426614174000\n" +
		"normal=kept\n"
	out := redact(in)
	for _, secret := range []string{"bearer-secret", "basic-secret", "json-secret", "api-secret", "cookie-secret", "second-cookie-secret", "set-cookie-secret", "client-secret-value", "123e4567-e89b-12d3-a456-426614174000"} {
		if strings.Contains(out, secret) {
			t.Fatalf("credential %q leaked: %q", secret, out)
		}
	}
	if !strings.Contains(out, "normal=kept") || !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("non-secret field or redaction marker missing: %q", out)
	}
}

// TestRunRedactsChildOutput proves Run applies the expanded redaction rules to
// the spawned command's combined stdout/stderr, not only the diagnostic helper.
func TestRunRedactsChildOutput(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "shim")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nprintf 'Authorization: Bearer child-bearer-secret\\npassword=child-password-secret\\n'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), ExecSpec{Path: bin})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	combined := res.Stdout + res.Stderr
	for _, secret := range []string{"child-bearer-secret", "child-password-secret"} {
		if strings.Contains(combined, secret) {
			t.Fatalf("child output leaked secret %q: %q", secret, combined)
		}
	}
	if !strings.Contains(combined, "[REDACTED]") {
		t.Fatalf("redaction marker missing: %q", combined)
	}
}

func TestRedactDiagnosticMasksExtendedSecretShapes(t *testing.T) {
	in := "EAB_HMAC=0123456789abcdef0123456789abcdef\n" +
		"tsig_key: dGVzaWcta2V5LW1hdGVyaWFs\n" +
		"Bearer abcdefghijklmnop.qrstuvwx\n" +
		"opaque 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n" +
		"uuid 123e4567-e89b-12d3-a456-426614174000\n"
	out := RedactDiagnostic(in)
	for _, secret := range []string{"0123456789abcdef0123456789abcdef", "dGVzaWcta2V5LW1hdGVyaWFs", "abcdefghijklmnop", "123e4567-e89b-12d3-a456-426614174000"} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret %q leaked: %q", secret, out)
		}
	}
}
