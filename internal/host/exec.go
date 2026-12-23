package host

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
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
var shareLinkValue = regexp.MustCompile(`(?i)\b(vless|vmess|trojan|ss|ssr|hysteria2?|tuic)://[^\s"'<>]+`)
var githubTokenValue = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`)
var privateKeyField = regexp.MustCompile(`(?i)(^|[^a-z0-9])((?:private[_-]?key|pre[_-]?shared[_-]?key|short[_-]?id))\s*["']?\s*[:=]\s*["']?([^\s"',;}]+)`)
var ansiEscape = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]`)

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
	s = shareLinkValue.ReplaceAllString(s, "[REDACTED SHARE LINK]")
	s = githubTokenValue.ReplaceAllString(s, "[REDACTED TOKEN]")
	s = secretLine.ReplaceAllString(s, "$1$2=[REDACTED]")
	s = privateKeyField.ReplaceAllString(s, "$1$2=[REDACTED]")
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

// RedactDiagnostic applies the command-output secret rules plus standalone
// UUID and share-link query masking to real-client diagnostic tails.
func RedactDiagnostic(s string) string {
	return redact(s)
}

// StripTerminalEscapes removes ANSI/VT escape sequences and C0 control bytes
// (except newline and tab) so untrusted output cannot drive the terminal.
func StripTerminalEscapes(s string) string {
	s = ansiEscape.ReplaceAllString(s, "")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\t' {
			b.WriteRune(r)
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// EchoSafe writes text that is safe for a terminal or log file: redacted and
// stripped of terminal escape/control sequences. Newlines are preserved.
func EchoSafe(w io.Writer, s string) (int, error) {
	return io.WriteString(w, StripTerminalEscapes(RedactDiagnostic(s)))
}

// SecureRemove overwrites regular files with zeros before unlinking them. It
// walks directories without following symlinks. Non-regular entries are
// removed normally. Best-effort: the first removal error is returned.
func SecureRemove(paths ...string) error {
	var firstErr error
	for _, path := range paths {
		if path == "" {
			continue
		}
		info, err := os.Lstat(path)
		if err != nil {
			if !os.IsNotExist(err) && firstErr == nil {
				firstErr = err
			}
			continue
		}
		if info.IsDir() {
			entries, err := os.ReadDir(path)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			for _, entry := range entries {
				if err := SecureRemove(filepath.Join(path, entry.Name())); err != nil && firstErr == nil {
					firstErr = err
				}
			}
			if err := os.RemoveAll(path); err != nil && firstErr == nil {
				firstErr = err
			}
			continue
		}
		if info.Mode().IsRegular() {
			zeroFile(path, info.Size())
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func zeroFile(path string, size int64) {
	if size <= 0 {
		return
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return
	}
	defer f.Close()
	buf := make([]byte, 32*1024)
	remaining := size
	for remaining > 0 {
		n := int64(len(buf))
		if n > remaining {
			n = remaining
		}
		if _, err := f.Write(buf[:n]); err != nil {
			return
		}
		remaining -= n
	}
	_ = f.Sync()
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
