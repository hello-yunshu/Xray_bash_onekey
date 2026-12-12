package legacybridge

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/acme"
)

// CertRenewalPlanInput is a read-only snapshot. Crontab and CronEnvironment
// must come from the same exact root-crontab read. No process environment or
// HOME is consulted. AccountKeyPath is hashed only; key bytes are never exposed.
type CertRenewalPlanInput struct {
	Root                       string
	Host                       string
	CurrentEntryIsLegacy       bool
	CronSnapshotAvailable      bool
	Crontab                    string
	CronEnvironment            []string
	AccountKeyPath             string // optional root-relative override; normally derived from Le_API
	OtherRenewalSourcesAudited bool
	OtherRenewalWriters        []string
}

// CertRenewalPlan contains non-secret renewal metadata. InventoryComplete
// means the inspected inputs were unambiguous; it is not handoff authorization.
type CertRenewalPlan struct {
	Domain                string   `json:"domain,omitempty"`
	ACMEHome              string   `json:"acmeHome,omitempty"`
	ACMEDirectory         string   `json:"acmeDirectory,omitempty"`
	CertWebroot           string   `json:"certWebroot,omitempty"`
	AccountKeyFingerprint string   `json:"accountKeyFingerprint,omitempty"`
	AccountKeyPath        string   `json:"-"`
	AccountConfigPath     string   `json:"-"`
	ScannedDomains        int      `json:"scannedDomains"`
	CronSchedule          string   `json:"cronSchedule,omitempty"`
	InventoryComplete     bool     `json:"inventoryComplete"`
	OtherRenewalWriters   []string `json:"otherRenewalWriters"`
	Blockers              []string `json:"blockers"`
}

var certPlanHost = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
var certPlanAssignment = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)=(.*)$`)

// InspectCertRenewalPlan accepts only one simple Bash-owned cron command,
// literal environment assignments and an isolated acme.sh home containing a
// single domain. Unknown shell constructs and filesystem ambiguity fail closed.
func InspectCertRenewalPlan(in CertRenewalPlanInput) CertRenewalPlan {
	p := CertRenewalPlan{Blockers: []string{}, OtherRenewalWriters: append([]string{}, in.OtherRenewalWriters...)}
	block := func(s string) {
		for _, old := range p.Blockers {
			if old == s {
				return
			}
		}
		p.Blockers = append(p.Blockers, s)
	}
	if !certPlanHost.MatchString(in.Host) || strings.Contains(in.Host, "..") {
		block("install metadata host is missing or invalid")
	} else {
		p.Domain = in.Host
	}
	if !in.CurrentEntryIsLegacy {
		block("current entry is not the Bash-managed legacy script")
	}
	if !in.CronSnapshotAvailable {
		block("root crontab snapshot is unavailable")
	}
	if !in.OtherRenewalSourcesAudited {
		block("cron.d and systemd renewal sources were not audited")
	}
	if len(in.OtherRenewalWriters) > 0 {
		block("additional certificate renewal writers are present")
	}
	if !filepath.IsAbs(in.Root) {
		block("installation root must be an explicit absolute path")
	}
	root, err := filepath.EvalSymlinks(in.Root)
	if err != nil {
		block("installation root is unavailable")
	}
	if len(p.Blockers) == 0 {
		env, err := parseCertPlanEnv(in.CronEnvironment)
		if err != nil {
			block(err.Error())
		} else {
			if badCronEnv(env) {
				block("cron environment contains an unsupported override")
			}
			jobs, err := parseCertPlanJobs(in.Crontab)
			if err != nil {
				block(err.Error())
			} else if len(jobs) != 1 {
				block("exactly one supported ssl_update.sh cron writer is required")
			} else {
				p.CronSchedule = jobs[0]
			}
			home := env["IDLELEO_ACME_HOME"]
			if home == "" && env["HOME"] != "" {
				home = filepath.Join(env["HOME"], ".acme.sh")
			}
			if home == "" || !filepath.IsAbs(home) {
				block("cron must provide a literal absolute HOME or IDLELEO_ACME_HOME")
			} else if rooted, err := certPlanRootedPath(root, home, true); err != nil {
				block("acme.sh home is unsafe or unavailable")
			} else {
				p.ACMEHome = rooted
			}
			if p.ACMEHome != "" && p.Domain != "" {
				configs, err := certPlanConfigs(p.ACMEHome)
				if err != nil {
					block(err.Error())
				} else {
					p.ScannedDomains = len(configs)
					if len(configs) != 1 || configs[0].domain != p.Domain {
						block("acme.sh home contains another or ambiguous renewal domain")
					} else {
						values, err := certPlanReadConfig(configs[0].path)
						if err != nil {
							block(err.Error())
						} else {
							p.ACMEDirectory = values["Le_API"]
							if err := certPlanCA(p.ACMEDirectory); err != nil {
								block("domain config has no supported explicit Le_API")
							}
							webroot := values["Le_Webroot"]
							if webroot == "" || !filepath.IsAbs(webroot) {
								block("domain config has no explicit absolute Le_Webroot")
							} else if rooted, err := certPlanRootedPath(root, webroot, true); err != nil {
								block("Le_Webroot is unsafe or unavailable")
							} else {
								p.CertWebroot = rooted
							}
							if override := env["IDLELEO_ACME_DIRECTORY"]; override != "" && override != p.ACMEDirectory {
								block("cron ACME directory override disagrees with Le_API")
							}
							if override := env["IDLELEO_ACME_HOME"]; override != "" && filepath.Clean(override) != filepath.Clean(home) {
								block("ACME home override is inconsistent")
							}
							if override := env["IDLELEO_ACME_LEGACY"]; override != "" && override != "1" {
								block("cron forces a non-legacy ACME mode")
							}
							if override := env["IDLELEO_DIR"]; override != "" && filepath.Clean(override) != "/etc/idleleo" {
								block("cron overrides the product root")
							}
							if override := env["IDLELEO_CERT_DIR"]; override != "" && filepath.Clean(override) != "/etc/idleleo/cert" {
								block("cron overrides the certificate output directory")
							}
							accountKeyRel := in.AccountKeyPath
							if accountKeyRel == "" {
								accountKeyRel, err = certPlanAccountKeyRelative(p.ACMEHome, root, p.ACMEDirectory)
							}
							if accountKeyRel == "" || err != nil {
								block("account key path is not uniquely identified")
							} else if keyPath, err := certPlanRootedPath(root, "/"+filepath.ToSlash(accountKeyRel), false); err != nil {
								block("account key is unsafe or unavailable")
							} else if rel, err := filepath.Rel(p.ACMEHome, keyPath); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
								block("account key is outside the selected acme.sh home")
							} else if fp, err := certPlanHash(keyPath); err != nil {
								block("account key cannot be fingerprinted")
							} else {
								p.AccountKeyFingerprint = fp
								p.AccountKeyPath = keyPath
								caConfigRel, caErr := certPlanCAConfigRelative(p.ACMEHome, root, p.ACMEDirectory)
								if caErr != nil {
									block("acme.sh CA account config path is ambiguous")
								} else if caConfig, caErr := certPlanRootedPath(root, "/"+filepath.ToSlash(caConfigRel), false); caErr != nil {
									block("acme.sh CA account config is unsafe or unavailable")
								} else {
									p.AccountConfigPath = caConfig
									if err := acme.ValidateLegacyAccountImport(acme.LegacyAccountImport{
										DirectoryURL: p.ACMEDirectory, CAConfigFile: p.AccountConfigPath, KeyFile: p.AccountKeyPath,
									}); err != nil {
										block("acme.sh account cannot be safely imported into Go")
									}
								}
							}
						}
					}
				}
			}
		}
	}
	sort.Strings(p.Blockers)
	p.InventoryComplete = len(p.Blockers) == 0
	return p
}

func auditCertRenewal(root string, a Audit) CertRenewalPlan {
	cronPath := mustResolve(root, crontabRel)
	cronText := ""
	cronAvailable := false
	if fi, err := os.Lstat(cronPath); err == nil && fi.Mode().IsRegular() && fi.Mode()&os.ModeSymlink == 0 && fi.Size() <= 1<<20 {
		if b, err := os.ReadFile(cronPath); err == nil {
			cronText = string(b)
			cronAvailable = true
		}
	}
	writers, sourcesAudited := inspectOtherRenewalSources(root)
	return InspectCertRenewalPlan(CertRenewalPlanInput{
		Root: root, Host: legacyHost(root),
		CurrentEntryIsLegacy:  a.Entry.SHA256 != "" && a.Entry.SHA256 == a.LegacyScript.SHA256 && !a.Entry.IsGoBridge,
		CronSnapshotAvailable: cronAvailable,
		Crontab:               cronText, CronEnvironment: certPlanEnvironmentBeforeSSL(cronText),
		OtherRenewalSourcesAudited: sourcesAudited, OtherRenewalWriters: writers,
	})
}

func legacyHost(root string) string {
	b, err := os.ReadFile(mustResolve(root, legacyConfigRel))
	if err != nil {
		return ""
	}
	var cfg legacyConfig
	if jsonErr := json.Unmarshal(b, &cfg); jsonErr != nil {
		return ""
	}
	return cfg.Host
}

func certPlanEnvironmentBeforeSSL(crontab string) []string {
	var env []string
	for _, raw := range strings.Split(crontab, "\n") {
		line := strings.TrimSpace(raw)
		if strings.Contains(line, "ssl_update.sh") {
			break
		}
		if certPlanAssignment.MatchString(line) {
			env = append(env, line)
		}
	}
	return env
}

var renewalMarkers = []string{"ssl_update.sh", "acme.sh", "certbot", "letsencrypt", "lego", "idleleo-schedule", "cert-renew"}

func inspectOtherRenewalSources(root string) ([]string, bool) {
	writers := []string{}
	complete := true
	inspectFile := func(rel string) {
		path, missing, pathErr := certPlanSourcePath(root, rel, false)
		if missing {
			return
		}
		if pathErr != nil {
			complete = false
			return
		}
		fi, err := os.Lstat(path)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
			complete = false
			return
		}
		b, err := os.ReadFile(path)
		if err != nil {
			complete = false
			return
		}
		if hasRenewalMarker(rel) || hasRenewalMarker(string(b)) {
			writers = append(writers, filepath.ToSlash(rel))
		}
	}
	inspectDir := func(rel string, recurse bool) {
		base, missing, pathErr := certPlanSourcePath(root, rel, true)
		if missing {
			return
		}
		if pathErr != nil {
			complete = false
			return
		}
		walkErr := filepath.WalkDir(base, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil || entry == nil {
				complete = false
				return filepath.SkipDir
			}
			if path == base {
				return nil
			}
			name := entry.Name()
			if entry.IsDir() {
				if strings.HasSuffix(name, ".wants") || strings.HasSuffix(name, ".requires") {
					return filepath.SkipDir
				}
				if !recurse {
					complete = false
					return filepath.SkipDir
				}
				return nil
			}
			if entry.Type()&os.ModeSymlink != 0 {
				if recurse && safeSystemdUnitSymlink(root, path) {
					// Enabled-unit links and aliases point at unit definitions that
					// are scanned through their canonical unit directories below.
					return nil
				}
				complete = false
				return nil
			}
			if !entry.Type().IsRegular() {
				return nil
			}
			if recurse && !strings.HasSuffix(name, ".service") && !strings.HasSuffix(name, ".timer") {
				return nil
			}
			if rel == "var/spool/cron/crontabs" && name == "root" {
				return nil
			}
			fileRel, _ := filepath.Rel(root, path)
			inspectFile(fileRel)
			return nil
		})
		if walkErr != nil {
			complete = false
		}
	}
	inspectFile("etc/crontab")
	inspectDir("etc/cron.d", false)
	for _, rel := range []string{"etc/cron.hourly", "etc/cron.daily", "etc/cron.weekly", "etc/cron.monthly", "var/spool/cron/crontabs"} {
		inspectDir(rel, false)
	}
	systemdRoots, rootsComplete := certPlanSystemdRoots(root)
	if !rootsComplete {
		complete = false
	}
	for _, rel := range systemdRoots {
		inspectDir(rel, true)
	}
	sort.Strings(writers)
	return writers, complete
}

func certPlanSystemdRoots(root string) ([]string, bool) {
	base, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, false
	}
	candidates := []string{"etc/systemd/system", "lib/systemd/system", "usr/lib/systemd/system"}
	allowed := map[string]bool{}
	for _, candidate := range candidates {
		resolved, err := filepath.EvalSymlinks(filepath.Join(base, filepath.FromSlash(candidate)))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, false
		}
		rel, err := filepath.Rel(base, resolved)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return nil, false
		}
		insideKnownRoot := false
		for _, known := range candidates {
			knownPath, knownErr := filepath.EvalSymlinks(filepath.Join(base, filepath.FromSlash(known)))
			if knownErr == nil && knownPath == resolved {
				insideKnownRoot = true
				break
			}
		}
		fi, statErr := os.Stat(resolved)
		if !insideKnownRoot || statErr != nil || !fi.IsDir() {
			return nil, false
		}
		allowed[filepath.Clean(rel)] = true
	}
	out := make([]string, 0, len(allowed))
	for rel := range allowed {
		out = append(out, rel)
	}
	sort.Strings(out)
	return out, true
}

func safeSystemdUnitSymlink(root, path string) bool {
	base, err := filepath.EvalSymlinks(root)
	if err != nil {
		return false
	}
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	if target == string(os.PathSeparator)+"dev/null" {
		return true
	}
	rel, err := filepath.Rel(base, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return false
	}
	inUnitTree := false
	for _, unitRoot := range []string{"etc/systemd/system", "lib/systemd/system", "usr/lib/systemd/system"} {
		if rel == unitRoot || strings.HasPrefix(rel, unitRoot+string(os.PathSeparator)) {
			inUnitTree = true
			break
		}
	}
	if !inUnitTree {
		return false
	}
	fi, err := os.Stat(target)
	return err == nil && fi.Mode().IsRegular()
}

func certPlanSourcePath(root, rel string, directory bool) (string, bool, error) {
	if !filepath.IsAbs(root) || filepath.IsAbs(rel) || rel == "." || rel == "" {
		return "", false, errors.New("invalid source path")
	}
	for _, part := range strings.Split(filepath.Clean(rel), string(os.PathSeparator)) {
		if part == ".." {
			return "", false, errors.New("source path escapes root")
		}
	}
	base, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", false, err
	}
	current := base
	parts := strings.Split(filepath.Clean(rel), string(os.PathSeparator))
	for i, part := range parts {
		current = filepath.Join(current, part)
		fi, err := os.Lstat(current)
		if os.IsNotExist(err) {
			return "", true, nil
		}
		if err != nil || fi.Mode()&os.ModeSymlink != 0 {
			return "", false, errors.New("source path is unreadable or symlinked")
		}
		if (i < len(parts)-1 || directory) && !fi.IsDir() {
			return "", false, errors.New("source path parent is not a directory")
		}
	}
	return current, false, nil
}

func hasRenewalMarker(contents string) bool {
	lower := strings.ToLower(contents)
	for _, marker := range renewalMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func certPlanAccountKeyRelative(home, root, directory string) (string, error) {
	return certPlanCAFileRelative(home, root, directory, "account.key")
}

func certPlanCAConfigRelative(home, root, directory string) (string, error) {
	return certPlanCAFileRelative(home, root, directory, "ca.conf")
}

func certPlanCAFileRelative(home, root, directory, filename string) (string, error) {
	u, err := url.Parse(directory)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || strings.Contains(u.Hostname(), ":") || u.User != nil || u.Fragment != "" {
		return "", errors.New("unsupported ACME account directory")
	}
	// acme.sh keys CA_DIR by hostname and directory path; it omits the
	// authority port and query parameters from the on-disk account path.
	parts := []string{"ca", u.Hostname()}
	for _, part := range strings.Split(strings.Trim(u.EscapedPath(), "/"), "/") {
		if part == "" {
			continue
		}
		if part == "." || part == ".." || strings.Contains(part, "%") || strings.ContainsAny(part, "\\\x00") {
			return "", errors.New("ambiguous ACME directory path")
		}
		parts = append(parts, part)
	}
	parts = append(parts, filename)
	homeRel, err := filepath.Rel(root, home)
	if err != nil || homeRel == ".." || strings.HasPrefix(homeRel, ".."+string(os.PathSeparator)) {
		return "", errors.New("acme.sh home escapes the installation root")
	}
	virtual := filepath.Join(string(os.PathSeparator), homeRel, filepath.Join(parts...))
	abs, err := certPlanRootedPath(root, virtual, false)
	if err != nil {
		return "", err
	}
	return filepath.Rel(root, abs)
}

func parseCertPlanEnv(lines []string) (map[string]string, error) {
	out := map[string]string{}
	for _, raw := range lines {
		m := certPlanAssignment.FindStringSubmatch(strings.TrimSpace(raw))
		if m == nil {
			return nil, errors.New("cron environment contains unsupported assignment syntax")
		}
		v := m[2]
		if strings.ContainsAny(v, "$`\\\n\r;|&<> ") {
			return nil, errors.New("cron environment contains dynamic or ambiguous values")
		}
		if len(v) >= 2 && ((v[0] == '\'' && v[len(v)-1] == '\'') || (v[0] == '"' && v[len(v)-1] == '"')) {
			v = v[1 : len(v)-1]
		}
		if strings.ContainsAny(v, "'\"") {
			return nil, errors.New("cron environment quoting is ambiguous")
		}
		if _, ok := out[m[1]]; ok {
			return nil, errors.New("cron environment repeats a variable")
		}
		out[m[1]] = v
	}
	return out, nil
}

func badCronEnv(env map[string]string) bool {
	allowed := map[string]bool{
		"HOME":                   true,
		"SHELL":                  true,
		"PATH":                   true,
		"IDLELEO_ACME_HOME":      true,
		"IDLELEO_ACME_DIRECTORY": true,
		"IDLELEO_ACME_LEGACY":    true,
	}
	for key, value := range env {
		if !allowed[key] || strings.ContainsAny(value, "$`\\\n\r") {
			return true
		}
		if key == "SHELL" && value != "/bin/sh" && value != "/bin/bash" {
			return true
		}
	}
	return false
}

func parseCertPlanJobs(crontab string) ([]string, error) {
	jobs := []string{}
	for _, raw := range strings.Split(crontab, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "ssl_update.sh") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 || len(fields) > 10 {
			return nil, errors.New("ssl_update.sh cron uses unsupported shell syntax")
		}
		for _, f := range fields[:5] {
			if strings.ContainsAny(f, "$`\\;'\"(){}") {
				return nil, errors.New("ssl_update.sh schedule is ambiguous")
			}
		}
		cmd := fields[5:]
		if cmd[0] == "/bin/bash" || cmd[0] == "/usr/bin/bash" {
			cmd = cmd[1:]
		}
		if len(cmd) == 0 || cmd[0] != "/etc/idleleo/scripts/ssl_update.sh" {
			return nil, errors.New("ssl_update.sh path is not the managed literal path")
		}
		if len(cmd) > 1 && !(len(cmd) == 3 && cmd[1] == ">/dev/null" && cmd[2] == "2>&1") {
			return nil, errors.New("ssl_update.sh command has unsupported arguments or redirection")
		}
		jobs = append(jobs, strings.Join(fields[:5], " "))
	}
	return jobs, nil
}

func certPlanRootedPath(root, abs string, directory bool) (string, error) {
	if !filepath.IsAbs(abs) || strings.ContainsAny(abs, "$`\\\n\r") {
		return "", errors.New("path must be an explicit absolute literal")
	}
	for _, part := range strings.Split(abs, string(os.PathSeparator)) {
		if part == ".." {
			return "", errors.New("path escapes root")
		}
	}
	rel := strings.TrimPrefix(filepath.Clean(abs), string(os.PathSeparator))
	if rel == "" || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", errors.New("path escapes root")
	}
	cur := root
	for i, part := range strings.Split(rel, string(os.PathSeparator)) {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("missing or symlink path component")
		}
		if i < len(strings.Split(rel, string(os.PathSeparator)))-1 || directory {
			if !fi.IsDir() {
				return "", errors.New("non-directory path component")
			}
		}
	}
	return cur, nil
}

type certPlanConfig struct{ domain, path string }

func certPlanConfigs(home string) ([]certPlanConfig, error) {
	entries, err := os.ReadDir(home)
	if err != nil {
		return nil, errors.New("acme.sh home cannot be scanned")
	}
	out := []certPlanConfig{}
	for _, e := range entries {
		if e.Type()&os.ModeSymlink != 0 {
			return nil, errors.New("acme.sh home contains a symlink")
		}
		if !e.IsDir() {
			continue
		}
		name := strings.TrimSuffix(e.Name(), "_ecc")
		if !certPlanHost.MatchString(name) {
			continue
		}
		p := filepath.Join(home, e.Name(), name+".conf")
		fi, err := os.Lstat(p)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return nil, errors.New("domain config is missing, symlinked or not regular")
		}
		out = append(out, certPlanConfig{name, p})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].domain < out[j].domain })
	return out, nil
}

func certPlanReadConfig(path string) (map[string]string, error) {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
		return nil, errors.New("domain config is unavailable or unsafe")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("domain config cannot be read")
	}
	defer f.Close()
	values := map[string]string{}
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 1024), 1<<20)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := certPlanAssignment.FindStringSubmatch(line)
		if m == nil {
			return nil, errors.New("domain config has unsupported shell syntax")
		}
		v := m[2]
		if strings.ContainsAny(v, "$`\\\n\r;|&<> ") {
			return nil, errors.New("domain config has dynamic syntax")
		}
		if len(v) >= 2 && ((v[0] == '\'' && v[len(v)-1] == '\'') || (v[0] == '"' && v[len(v)-1] == '"')) {
			v = v[1 : len(v)-1]
		}
		if strings.ContainsAny(v, "'\"") {
			return nil, errors.New("domain config quoting is ambiguous")
		}
		if m[1] == "Le_API" || m[1] == "Le_Webroot" {
			if _, ok := values[m[1]]; ok {
				return nil, errors.New("domain config repeats a required field")
			}
			values[m[1]] = v
		}
	}
	if s.Err() != nil {
		return nil, errors.New("domain config read was incomplete")
	}
	if values["Le_API"] == "" || values["Le_Webroot"] == "" {
		return nil, errors.New("domain config is missing Le_API or Le_Webroot")
	}
	return values, nil
}

func certPlanCA(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("invalid CA URL")
	}
	return nil
}

func certPlanHash(path string) (string, error) {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || fi.Size() > 1<<20 || fi.Mode().Perm()&0o077 != 0 {
		return "", errors.New("unsafe account key")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
