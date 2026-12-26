package cli

import (
	"fmt"
	"strings"
)

// flagSpec is the accepted flag vocabulary for one command path. Names are
// stored without leading dashes. Value flags consume the following argument so
// a value that happens to start with "-" is not mistaken for an unknown flag.
type flagSpec struct {
	values []string
	bools  []string
}

func (s flagSpec) allowed(name string) (takesValue, ok bool) {
	for _, v := range s.values {
		if v == name {
			return true, true
		}
	}
	for _, b := range s.bools {
		if b == name {
			return false, true
		}
	}
	return false, false
}

// checkUnknown returns the first token that looks like a flag but is not part
// of this command's vocabulary, or "" when every token is accepted. Both
// -name and --name are accepted (legacy callers use both), a bare "--" ends
// option parsing, and --name=value is validated by name only.
func (s flagSpec) checkUnknown(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return ""
		}
		name, _, hasInline, isFlag := splitFlagToken(a)
		if !isFlag {
			continue
		}
		takesValue, ok := s.allowed(name)
		if !ok {
			return a
		}
		if hasInline {
			continue
		}
		if takesValue && i+1 < len(args) {
			i++ // consume the value, even when it starts with "-"
		}
	}
	return ""
}

// splitFlagToken normalises -name / --name / --name=value. A bare "-" or "--"
// is not a flag token.
func splitFlagToken(a string) (name, inline string, hasInline, isFlag bool) {
	if a == "-" || a == "--" || !strings.HasPrefix(a, "-") {
		return "", "", false, false
	}
	name = strings.TrimPrefix(a, "-")
	name = strings.TrimPrefix(name, "-")
	if name == "" {
		return "", "", false, false
	}
	if eq := strings.IndexByte(name, '='); eq >= 0 {
		return name[:eq], name[eq+1:], true, true
	}
	return name, "", false, true
}

// specOf builds a spec whose every command also accepts the shared output
// flags, so specs only enumerate their own vocabulary.
func specOf(values []string, bools ...string) flagSpec {
	shared := append([]string{"json", "help"}, bools...)
	return flagSpec{values: values, bools: shared}
}

// installSpecValues are the deployment plan flags shared by `xray install` and
// `xray generate`.
var installSpecValues = []string{
	"mode", "transport", "domain", "target", "path", "service-name",
	"uuid", "uuid5", "email", "flow", "private-key", "private-key-file", "short-id", "role",
	"unknown-sni-policy", "backend", "listen", "port", "public-port", "redirect-port",
	"ws-port", "grpc-port", "xhttp-port",
	"server-names", "cert", "cert-key",
}

// certSpecValues are the ACME issuance/renewal flags shared by issue and renew.
var certSpecValues = []string{
	"domain", "webroot", "cert-out", "key-out", "directory", "account-dir",
	"account-key", "state", "cert-group", "renew-before", "ca-cert", "email",
	"reload-command", "challenge", "dns-provider", "dns-hook", "dns-nameserver",
	"dns-zone", "dns-tsig-key", "dns-tsig-secret", "dns-tsig-algorithm",
	"dns-resolver", "dns-propagation-timeout", "dns-polling-interval",
	"eab-kid", "eab-hmac",
}

// commandFlags is the whitelist used to reject misspelled flags instead of
// silently ignoring them. Keys are the exact command paths that own flags.
var commandFlags = map[string]flagSpec{
	"status":         specOf(nil),
	"show":           specOf([]string{"path"}),
	"config inspect": specOf([]string{"path"}),
	"change set-inbound-port": specOf(
		[]string{"sandbox", "port", "inbound", "validator", "service", "fault", "path"},
		"container"),
	"change recover": specOf(nil, "container"),

	"xray generate": specOf(
		append(append([]string{}, installSpecValues...), "out", "nginx-out", "fragments-out", "from-config", "nginx-bin"),
		"force", "allow-non-loopback"),
	"xray install": specOf(
		append(append([]string{}, installSpecValues...), "binary", "nginx-bin", "local-ip", "listen-port"),
		"keep-config", "rewrite-config", "external-nginx-managed", "no-service", "container", "allow-non-loopback", "no-freedom-allow-rule"),
	"xray reinstall":      specOf([]string{"dir", "set", "validator", "nginx", "service"}, "yes", "edit", "container", "dry-run", "skip-validate", "json"),
	"xray uninstall":      specOf(nil, "purge", "keep-nginx-conf", "container"),
	"xray recover":        specOf(nil, "container"),
	"xray share":          specOf([]string{"path", "inbound", "public-port", "host", "public-security", "user"}, "qr", "write-info"),
	"xray relay":          specOf([]string{"target", "listen-port", "listen-address", "out"}, "force"),
	"xray user list":      specOf([]string{"path", "inbound"}),
	"xray balance list":   specOf([]string{"upstream"}),
	"xray balance add":    specOf([]string{"upstream", "host", "port", "weight"}, "probe", "container"),
	"xray balance remove": specOf([]string{"upstream", "host", "port"}, "container"),
	"xray tls":            specOf([]string{"version"}, "container"),
	"xray guard show":     specOf(nil),
	"xray guard set": specOf(
		[]string{"policy", "decoy-domain", "decoy-cert", "decoy-key", "decoy-ip"},
		"dry-run", "container"),
	"xray cert clear":      specOf([]string{"expected-plan-sha256"}, "include-plan-sha256", "yes", "dry-run", "container"),
	"xray cert status":     specOf([]string{"cert", "key"}),
	"capabilities":         specOf(nil),
	"xray config validate": specOf([]string{"path", "file"}, "allow-non-loopback"),
	"xray config diff":     specOf([]string{"path", "file"}, "allow-non-loopback"),
	"xray config apply": specOf([]string{"path", "file"},
		"from-overlay", "dry-run", "no-restart", "no-probe", "allow-non-loopback", "container", "yes"),
	"xray config rebaseline":   specOf([]string{"path", "reason"}, "accept", "no-check", "container", "yes"),
	"xray config overlay show": specOf([]string{"path"}),
	"xray config edit": specOf(
		[]string{"path", "listen", "port", "public-port", "redirect-port", "transport", "add-transport", "ws-path", "xhttp-path",
			"grpc-service-name", "target", "server-names", "uuid", "uuid5", "ws-port", "grpc-port", "xhttp-port",
			"domain", "cert", "cert-key", "relay-target", "relay-listen-port", "host",
			"short-id", "short-id-remove", "fp", "spx", "confirm-reality-rotation"},
		"dry-run", "no-restart", "no-probe", "yes", "rewrite-config", "container", "allow-non-loopback",
		"short-id-auto", "short-id-list", "rotate-reality-private-key", "no-freedom-allow-rule"),
	"xray logs show":    specOf([]string{"kind", "lines"}, "follow"),
	"xray logs clean":   specOf(nil, "yes", "container"),
	"xray logs rotate":  specOf(nil, "container"),
	"xray traffic":      specOf([]string{"port", "interface", "duration"}, "no-install-package"),
	"xray nginx-files":  specOf([]string{"name", "upstream", "content", "host", "port", "weight"}, "container", "firewall"),
	"xray target-probe": specOf([]string{"host", "port"}),
	"xray block": specOf([]string{"path", "kind", "value", "geodata-url"},
		"yes", "dry-run", "no-restart", "no-probe", "container"),
	"xray block status":     specOf(nil),
	"xray block apply":      specOf([]string{"path", "kind", "value", "geodata-url"}, "yes", "dry-run", "no-restart", "no-probe", "container"),
	"xray block off":        specOf([]string{"path", "kind", "value", "geodata-url"}, "yes", "dry-run", "no-restart", "no-probe", "container"),
	"xray block ads":        specOf([]string{"sandbox"}, "enable", "disable", "container"),
	"xray block private-ip": specOf([]string{"sandbox"}, "enable", "disable", "container"),
	"xray block bittorrent": specOf([]string{"sandbox"}, "enable", "disable", "container"),
	"xray block country":    specOf([]string{"path"}, "container"),
	"xray block custom":     specOf([]string{"kind", "value", "path"}, "container"),

	"fail2ban status":       specOf(nil),
	"fail2ban install":      specOf(nil, "container", "no-nginx-no-host", "no-nginx-tls-error", "no-install-package"),
	"fail2ban uninstall":    specOf(nil, "container", "force"),
	"fail2ban banned":       specOf([]string{"jail"}),
	"fail2ban unban":        specOf([]string{"jail", "ip"}),
	"fail2ban trust add":    specOf([]string{"jail", "ip"}, "container"),
	"fail2ban trust del":    specOf([]string{"jail", "ip"}, "container"),
	"fail2ban jail enable":  specOf([]string{"name"}, "container"),
	"fail2ban jail disable": specOf([]string{"name"}, "container"),
	"xray user add": specOf(
		[]string{"inbound", "sandbox", "validator", "service", "uuid", "email", "flow", "short-id", "level", "path", "fault", "xray", "api-server"},
		"container", "experimental-hot", "managed-systemd"),
	"xray user remove": specOf(
		[]string{"inbound", "sandbox", "validator", "service", "uuid", "email", "flow", "short-id", "level", "path", "fault", "xray", "api-server"},
		"container", "experimental-hot", "managed-systemd"),
	"xray api status": specOf([]string{"sandbox", "path", "xray", "api-server"}),
	"xray api enable": specOf(
		[]string{"sandbox", "path", "validator", "service", "api-port", "fault", "xray", "api-server"},
		"container"),
	"xray user email": specOf(
		[]string{"inbound", "sandbox", "validator", "service", "uuid", "email", "new-email", "path", "fault"},
		"container", "dry-run", "managed-systemd"),
	"xray user uuid": specOf(
		[]string{"inbound", "sandbox", "validator", "service", "uuid", "email", "new-uuid", "uuid5", "path", "fault"},
		"container", "dry-run", "managed-systemd"),
	"xray cert issue": specOf(
		certSpecValues,
		"production", "insecure-skip-verify", "no-staging-check", "takeover", "force", "dns-skip-propagation-check", "standalone", "legacy-acme-sh"),
	"xray cert revoke":      specOf(certSpecValues, "production", "insecure-skip-verify"),
	"xray cert auto-update": specOf([]string{"domain", "webroot", "cert-out", "key-out"}, "container"),
	"xray cert renew": specOf(
		certSpecValues,
		"production", "insecure-skip-verify", "takeover", "force", "dry-run", "dns-skip-propagation-check", "standalone", "legacy-acme-sh"),

	"bridge audit":         specOf(nil, "summary"),
	"ops summary":          specOf(nil),
	"ops system":           specOf(nil),
	"net public":           specOf(nil),
	"net overlap":          specOf([]string{"left", "right"}),
	"net runtime":          specOf(nil),
	"net listeners":        specOf([]string{"port"}),
	"tcp base":             specOf(nil, "container"),
	"schedule cert-assert": specOf(nil),
	"bridge prepare":       specOf([]string{"candidate", "candidate-manifest", "recovery", "fault"}, "acknowledge-custom", "container"),
	"bridge validate":      specOf([]string{"xray", "nginx"}, "container"),
	"bridge activate":      specOf([]string{"crontab", "fault"}, "container"),
	"bridge recover":       specOf(nil, "container"),
	"bridge deactivate":    specOf([]string{"export"}, "container"),
	"bridge status":        specOf(nil),
	"recover":              specOf(nil, "container"),

	"metadata import": specOf([]string{"from"}, "container"),
	"metadata export": specOf([]string{"out"}),

	"schedule install": specOf(
		[]string{"interval", "geodata-url", "cert-domain", "cert-webroot", "cert-out", "cert-key-out", "acme-directory", "acme-email", "alert-webhook"},
		"container", "auto-update", "acme-production"),
	"schedule remove": specOf(nil, "container"),
	"schedule run":    specOf([]string{"jobs", "job"}),
	"schedule alert":  specOf([]string{"job", "detail"}),
	"schedule status": specOf(nil),

	"update status":    specOf(nil),
	"update component": specOf([]string{"manifest-url", "component"}, "container"),
	"update check":     specOf([]string{"manifest-url"}),
	"update preflight": specOf([]string{"manifest", "component"}),
	"update configure": specOf([]string{"manifest-url", "install-path"}, "container"),
	"update apply":     specOf([]string{"manifest-url"}, "container", "script", "yes", "allow-major"),

	"stats":               specOf([]string{"path", "pattern", "timeout", "interval", "samples", "sandbox", "validator", "service", "listen"}, "watch", "reset", "yes", "container", "managed-systemd"),
	"stats enable":        specOf([]string{"sandbox", "validator", "service"}, "container", "managed-systemd"),
	"stats disable":       specOf([]string{"sandbox", "validator", "service"}, "container", "managed-systemd"),
	"stats repair-listen": specOf([]string{"sandbox", "validator", "service", "listen"}, "container"),
	"stats reset":         specOf([]string{"path", "pattern", "sandbox", "validator", "service"}, "yes", "container"),

	"service status":  specOf([]string{"unit"}),
	"service start":   specOf([]string{"unit"}, "container"),
	"service stop":    specOf([]string{"unit"}, "container"),
	"service restart": specOf([]string{"unit"}, "container"),
	"service reload":  specOf([]string{"unit"}, "container"),
	"service enable":  specOf([]string{"unit"}, "container"),
	"service disable": specOf([]string{"unit"}, "container"),
	"service logs":    specOf([]string{"unit", "lines"}),

	"deps check":   specOf(nil),
	"deps install": specOf(nil, "yes", "container"),

	"language":      specOf(nil),
	"language show": specOf(nil),
	"language set":  specOf([]string{"locale"}, "container"),

	"uninstall": specOf(nil, "purge", "keep-nginx-conf", "container"),

	"update xray":  specOf([]string{"manifest"}, "json", "container", "no-restart"),
	"update nginx": specOf([]string{"manifest", "tested-version", "tested-manifest-url"}, "json", "container", "no-restart"),

	"container status":    specOf(nil),
	"container supervise": specOf(nil, "container"),
	"container up":        specOf(nil, "container", "dry-run"),
	"container down":      specOf(nil, "container"),

	"net dns":             specOf([]string{"domain", "resolver", "policy", "server-ipv4", "server-ipv6"}),
	"net firewall status": specOf(nil),
	"net firewall apply":  specOf([]string{"tcp", "udp", "family"}, "container", "dry-run"),
	"net firewall revert": specOf(nil, "container", "dry-run"),

	"tcp status":   specOf(nil),
	"tcp plan":     specOf([]string{"profile"}),
	"tcp apply":    specOf([]string{"profile"}, "confirm"),
	"tcp rollback": specOf(nil),

	"speedtest":          specOf([]string{"server", "bytes", "samples", "timeout"}),
	"rill status":        specOf([]string{"sandbox"}),
	"rill verify":        specOf([]string{"sandbox"}),
	"rill verify-static": specOf([]string{"sandbox"}),
	"rill diagnose":      specOf([]string{"sandbox"}),
	"rill timeline":      specOf([]string{"sandbox"}),
	"rill rillml":        specOf([]string{"sandbox"}),
	"rill fuse-ack":      specOf([]string{"sandbox"}, "container"),
	"rill mode":          specOf([]string{"sandbox"}, "container"),
	"rill route-stage":   specOf([]string{"sandbox"}, "container"),
	"rill auto status":   specOf(nil),
	"rill auto confirm":  specOf(nil, "container"),
	"rill auto revoke":   specOf(nil, "container"),
	"rill install": specOf(
		[]string{"bundle", "bundle-sha256", "helper", "helper-sha256", "pin", "release-version", "release-base-url", "sandbox"},
		"yes", "upgrade", "container"),
	"rill self-check":         specOf([]string{"sandbox", "root"}),
	"rill host-health":        specOf([]string{"sandbox", "root"}),
	"rill post-verify":        specOf([]string{"sandbox", "root"}),
	"rill reload-manager":     specOf([]string{"sandbox", "root"}, "container"),
	"rill sync-helpers":       specOf([]string{"sandbox", "root", "src"}, "container"),
	"rill candidate-guard":    specOf([]string{"sandbox", "root", "file"}),
	"rill reconcile":          specOf([]string{"sandbox", "root", "channel", "installed", "candidate"}, "container"),
	"rill reconfigure":        specOf([]string{"sandbox", "root", "action"}, "container", "force"),
	"rill download-candidate": specOf([]string{"sandbox", "root", "url", "sha256"}, "container"),
	"rill replace-candidate":  specOf([]string{"sandbox", "root", "main", "candidate"}, "container"),
	"rill refresh-main":       specOf([]string{"sandbox", "root", "main", "src"}, "container"),
	"rill units":              specOf([]string{"sandbox", "root", "action", "payload"}, "container"),
	"rill candidate-failure":  specOf([]string{"sandbox", "root", "stage", "reason"}, "container"),
	"rill uninstall":          specOf([]string{"sandbox"}, "purge", "yes", "container", "abort"),

	"doctor":         specOf([]string{"probe-url", "probe-expect"}, "deep", "client-probe"),
	"repair":         specOf(nil, "dry-run", "fix-lock", "container"),
	"backup create":  specOf([]string{"out"}, "include-geodata", "container"),
	"backup verify":  specOf([]string{"archive"}),
	"backup restore": specOf([]string{"archive"}, "no-pre-backup", "allow-cross-arch", "dry-run", "container", "yes"),
	"backup recover": specOf(nil, "json", "container", "dry-run"),
}

// checkFlags validates args against the command whitelist. ok is false when the
// key is not a known command path, so the caller keeps its existing usage path.
func checkFlags(opts Options, cfg config, args []string, key string) (rc int, ok bool) {
	spec, known := commandFlags[key]
	if !known {
		return 0, false
	}
	if bad := spec.checkUnknown(args); bad != "" {
		// The parity suite (F08/F18/F19) pins this exact English token; localizing
		// it is a stderr-contract change that needs the owner's approval, so the
		// literal stays and the entry is justified in user_messages.json.
		fmt.Fprintf(opts.Err, "unknown flag: %s\n", bad)
		return 2, true
	}
	return 0, true
}
