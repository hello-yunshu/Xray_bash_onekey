package host

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// DefaultTimeout bounds every external validator/service command.
const DefaultTimeout = 10 * time.Second

// MaxOutput keeps validator noise out of logs and UI.
const MaxOutput = 64 * 1024

// FixedPATH is the only search path for external binaries.
const FixedPATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// ExecSpec is a shell-free command description.
type ExecSpec struct {
	Path string
	Args []string
	// Env adds KEY=VALUE entries on top of the fixed environment. It is used
	// for XRAY_LOCATION_ASSET, which Xray needs to find the GeoData files.
	Env     []string
	Timeout time.Duration
}

// ExecResult captures exit status and bounded, redacted output.
type ExecResult struct {
	ExitCode int
	Stdout   string
	Stderr   string
	TimedOut bool
}

var secretLine = regexp.MustCompile(`(?i)(^|[^a-z0-9])((?:privateKey|private_key|shortId|short_id|password|token|uuid|id))\s*["']?\s*[:=]\s*["']?([^\s"',}]+)`)
var probeQuerySecret = regexp.MustCompile(`(?i)([?&](?:pbk|sid)=)([^&#\s"']+)`)
var authorizationValue = regexp.MustCompile(`(?i)("?(?:proxy-)?authorization"?\s*[:=]\s*"?)([^\r\n"]*)`)
var cookieHeaderValue = regexp.MustCompile(`(?i)("?(?:set-)?cookie"?\s*[:=]\s*"?)([^\r\n"]*)`)
var credentialField = regexp.MustCompile(`(?i)(^|[^a-z0-9])((?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|secret[_-]?key))\s*["']?\s*[:=]\s*["']?([^\s"',;}]+)`)
var extraSecretField = regexp.MustCompile(`(?i)(^|[^a-z0-9])((?:hmac|eab[_-]?hmac|tsig[_-]?key|secret|api[_-]?token|auth[_-]?token|session[_-]?id|sessionid|passwd|pass|credential|credentials|access[_-]?key|secret[_-]?access[_-]?key))\s*["']?\s*[:=]\s*["']?([^\s"',;}]+)`)
var bearerValue = regexp.MustCompile(`(?i)\b(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})`)
var opaqueCredential = regexp.MustCompile(`\b(?:[A-Fa-f0-9]{32,}|[A-Za-z0-9+/]{40,}={0,2})\b`)
var standardUUID = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
var privateKeyBlock = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`)

// ResolveBinary accepts an absolute executable or a bare name found in the
// fixed PATH. It never consults the caller's PATH.
func ResolveBinary(name string) (string, error) {
	if strings.TrimSpace(name) == "" {
		return "", errors.New("empty executable")
	}
	if strings.Contains(name, "/") {
		if !filepath.IsAbs(name) {
			return "", errors.New("relative executable paths are refused")
		}
		fi, err := os.Stat(name)
		if err != nil {
			return "", err
		}
		if !fi.Mode().IsRegular() || fi.Mode().Perm()&0111 == 0 {
			return "", fmt.Errorf("not an executable file: %s", name)
		}
		return name, nil
	}
	for _, dir := range strings.Split(FixedPATH, ":") {
		p := filepath.Join(dir, name)
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		if fi.Mode().IsRegular() && fi.Mode().Perm()&0111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("executable not found in fixed PATH: %s", name)
}

// Run executes without a shell, with timeout and output limits.
func Run(ctx context.Context, spec ExecSpec) (ExecResult, error) {
	bin, err := ResolveBinary(spec.Path)
	if err != nil {
		return ExecResult{}, err
	}
	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, spec.Args...)
	// WaitDelay bounds the wait for inherited stdio after the process exits or
	// the timeout fires. Without it, a child that keeps stdout open can defeat
	// the timeout entirely.
	cmd.WaitDelay = time.Second
	cmd.Env = append([]string{
		"PATH=" + FixedPATH,
		"HOME=/",
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
	}, spec.Env...)
	var out, errOut limitedBuffer
	cmd.Stdout = &out
	cmd.Stderr = &errOut
	err = cmd.Run()
	res := ExecResult{Stdout: redact(out.String()), Stderr: redact(errOut.String())}
	if cctx.Err() == context.DeadlineExceeded {
		res.TimedOut = true
		return res, fmt.Errorf("command timed out after %s", timeout)
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			res.ExitCode = ee.ExitCode()
			return res, nil
		}
		return res, err
	}
	return res, nil
}

func redact(s string) string {
	s = privateKeyBlock.ReplaceAllString(s, "[REDACTED PRIVATE KEY BLOCK]")
	return secretLine.ReplaceAllString(s, "$1$2=[REDACTED]")
}

// RedactDiagnostic applies the command-output secret rules plus standalone
// UUID and share-link query masking to real-client diagnostic tails.
func RedactDiagnostic(s string) string {
	s = redact(s)
	s = authorizationValue.ReplaceAllString(s, "$1[REDACTED]")
	s = cookieHeaderValue.ReplaceAllString(s, "$1[REDACTED]")
	s = credentialField.ReplaceAllString(s, "$1$2=[REDACTED]")
	s = extraSecretField.ReplaceAllString(s, "$1$2=[REDACTED]")
	s = bearerValue.ReplaceAllString(s, "$1[REDACTED]")
	s = probeQuerySecret.ReplaceAllString(s, "$1[REDACTED]")
	s = standardUUID.ReplaceAllString(s, "[REDACTED UUID]")
	s = redactOpaqueCredentials(s)
	return s
}

type limitedBuffer struct {
	buf bytes.Buffer
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	room := MaxOutput - l.buf.Len()
	if room <= 0 {
		return len(p), nil
	}
	if len(p) > room {
		p = p[:room]
	}
	_, _ = l.buf.Write(p)
	return len(p), nil
}

func (l *limitedBuffer) String() string { return l.buf.String() }

// redactOpaqueCredentials masks long hex digests and mixed base64 tokens but
// deliberately leaves ordinary long words/identifiers readable.
func redactOpaqueCredentials(s string) string {
	return opaqueCredential.ReplaceAllStringFunc(s, func(tok string) string {
		hasDigit := strings.ContainsAny(tok, "0123456789")
		hasSymbol := strings.ContainsAny(tok, "+/=")
		if hasDigit || hasSymbol {
			return "[REDACTED TOKEN]"
		}
		return tok
	})
}
