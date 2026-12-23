package cli

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

// depsExec and depsResolveBinary are seams so tests can exercise the
// package-manager selection, confirmation gate and report contract without
// installing anything on the host.
var (
	depsExec          = host.Run
	depsResolveBinary = func(name string) error {
		_, err := host.ResolveBinary(name)
		return err
	}
	depsDetectPackage      = detectPackageManager
	depsGeteuid            = os.Geteuid
	depsRequireSystemWrite = host.RequireSystemWrite
)

// depsRequired mirrors the Bash dependency_install baseline: the read-only
// helpers the manager shells out to, plus the cron subsystem. The binary is
// what the manager checks; the package name varies by package-manager family.
type depPackage struct {
	binary string
	deb    string
	rpm    string
	alpine string
	suse   string
}

var depsRequired = []depPackage{
	{binary: "bc", deb: "bc", rpm: "bc", alpine: "bc", suse: "bc"},
	{binary: "curl", deb: "curl", rpm: "curl", alpine: "curl", suse: "curl"},
	// Debian/Ubuntu/Fedora dbus packages install dbus-daemon, not a `dbus`
	// binary; probing `dbus` reported the package missing forever.
	{binary: "dbus-daemon", deb: "dbus", rpm: "dbus", alpine: "dbus", suse: "dbus-1"},
	{binary: "git", deb: "git", rpm: "git", alpine: "git", suse: "git"},
	{binary: "jq", deb: "jq", rpm: "jq", alpine: "jq", suse: "jq"},
	{binary: "lsof", deb: "lsof", rpm: "lsof", alpine: "lsof", suse: "lsof"},
	{binary: "python3", deb: "python3", rpm: "python3", alpine: "python3", suse: "python3"},
	{binary: "qrencode", deb: "qrencode", rpm: "qrencode", alpine: "qrencode", suse: "qrencode"},
	{binary: "crontab", deb: "cron", rpm: "crontabs", alpine: "busybox-initscripts", suse: "cron"},
	{binary: "ping", deb: "iputils-ping", rpm: "iputils", alpine: "iputils", suse: "iputils"},
}

var safePackageName = regexp.MustCompile(`^[a-z0-9._+-]+$`)

// packageFamily identifies the host package manager family.
type packageFamily string

const (
	familyDebian packageFamily = "debian"
	familyRPM    packageFamily = "rpm"
	familyAlpine packageFamily = "alpine"
	familySuse   packageFamily = "suse"
)

// detectPackageManager reads /etc/os-release first and falls back to the
// binaries present in the fixed PATH. It never installs a manager itself.
func detectPackageManager() (packageFamily, string) {
	if id := strings.ToLower(strings.TrimSpace(osReleaseValue("ID"))); id != "" {
		switch {
		case strings.Contains(id, "debian") || strings.Contains(id, "ubuntu") || strings.Contains(id, "linuxmint"):
			return familyDebian, "apt-get"
		case strings.Contains(id, "rhel") || strings.Contains(id, "centos") || strings.Contains(id, "rocky") ||
			strings.Contains(id, "almalinux") || strings.Contains(id, "fedora") || strings.Contains(id, "ol"):
			if depsResolveBinary("dnf") == nil {
				return familyRPM, "dnf"
			}
			return familyRPM, "yum"
		case strings.Contains(id, "alpine"):
			return familyAlpine, "apk"
		case strings.Contains(id, "suse") || strings.Contains(id, "opensuse"):
			return familySuse, "zypper"
		}
	}
	for _, pm := range []struct {
		bin     string
		family  packageFamily
		manager string
	}{
		{"apt-get", familyDebian, "apt-get"},
		{"dnf", familyRPM, "dnf"},
		{"yum", familyRPM, "yum"},
		{"apk", familyAlpine, "apk"},
		{"zypper", familySuse, "zypper"},
	} {
		if err := depsResolveBinary(pm.bin); err == nil {
			return pm.family, pm.manager
		}
	}
	return "", ""
}

func osReleaseValue(key string) string {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, key+"=") {
			return strings.Trim(strings.TrimPrefix(line, key+"="), "\"'")
		}
	}
	return ""
}

func (f packageFamily) packageName(d depPackage) string {
	switch f {
	case familyRPM:
		return d.rpm
	case familyAlpine:
		return d.alpine
	case familySuse:
		return d.suse
	default:
		return d.deb
	}
}

// missingDeps returns the required binaries that are not resolvable in the
// fixed PATH. The check is read-only: it never runs a package manager.
func missingDeps() []depPackage {
	missing := []depPackage{}
	for _, d := range depsRequired {
		if err := depsResolveBinary(d.binary); err != nil {
			missing = append(missing, d)
		}
	}
	return missing
}

// depsCommand implements the dependency inventory and package-manager helper
// (C-295/C-296). `deps check` lists what is missing without writing;
// `deps install` installs the whitelisted packages through the detected host
// package manager. It is deliberately conservative: an unknown manager, a
// sandbox root, or a non-root caller is refused instead of guessing a command.
func depsCommand(ctx context.Context, opts Options, cfg config, args []string) int {
	sub := "check"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		args = args[1:]
	}
	switch sub {
	case "check":
		return depsCheck(opts, cfg)
	case "install":
		return depsInstall(ctx, opts, cfg, args)
	default:
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.deps.usage"))
		return 2
	}
}

func depsCheck(opts Options, cfg config) int {
	missing := missingDeps()
	if len(missing) == 0 {
		fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "cli.deps.allPresent"))
		return 0
	}
	names := make([]string, 0, len(missing))
	for _, d := range missing {
		names = append(names, d.binary)
	}
	fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.deps.missing", strings.Join(names, ", ")))
	return 1
}

func depsInstall(ctx context.Context, opts Options, cfg config, args []string) int {
	if cfg.root != "/" {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.deps.install.sandboxRefused"))
		return 2
	}
	if depsGeteuid() != 0 {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.deps.install.rootRequired"))
		return 6
	}
	if err := depsRequireSystemWrite(cfg.root, hasFlag(args, "--container")); err != nil {
		fmt.Fprint(opts.Err, err.Error()+"\n")
		return 2
	}
	if !hasFlag(args, "--yes") {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.deps.install.confirm"))
		return 2
	}

	family, manager := depsDetectPackage()
	if manager == "" {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.deps.install.unsupportedManager"))
		return 2
	}

	missing := missingDeps()
	if len(missing) == 0 {
		fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "cli.deps.allPresent"))
		return 0
	}
	packages := make([]string, 0, len(missing))
	seen := map[string]bool{}
	for _, d := range missing {
		name := family.packageName(d)
		if !safePackageName.MatchString(name) || seen[name] {
			continue
		}
		seen[name] = true
		packages = append(packages, name)
	}
	if len(packages) == 0 {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.deps.install.unsupportedManager"))
		return 2
	}

	var cmdArgs []string
	switch family {
	case familyDebian:
		cmdArgs = append([]string{"-y", "install"}, packages...)
	case familyRPM:
		cmdArgs = append([]string{"-y", "install"}, packages...)
	case familyAlpine:
		cmdArgs = append([]string{"add", "--no-cache"}, packages...)
	case familySuse:
		cmdArgs = append([]string{"--non-interactive", "install"}, packages...)
	}

	res, err := depsExec(ctx, host.ExecSpec{
		Path:    manager,
		Args:    cmdArgs,
		Timeout: 5 * time.Minute,
	})
	if err != nil {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.deps.install.failed", err.Error()))
		return 1
	}
	if res.ExitCode != 0 {
		fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.deps.install.failed",
			fmt.Sprintf("exit %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr+res.Stdout))))
		return 1
	}
	fmt.Fprint(opts.Out, i18n.T(cfg.lang, "cli.deps.installedVia", manager, strings.Join(packages, ", "))+"\n")
	return 0
}
