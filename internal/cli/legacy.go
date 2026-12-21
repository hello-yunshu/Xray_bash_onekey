package cli

import "strings"

// translateLegacyArgs maps the widely scripted Bash one-line flags onto their
// native Go subcommands (C02-C05/C13/C14 and common neighbours). Unknown flags
// pass through unchanged so normal CLI parsing and error codes still apply.
func translateLegacyArgs(args []string) []string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "--root", "--lang":
			i++
			continue
		case "--json", "--help", "-h", "--version":
			continue
		}
		if !isLegacyAlias(a) {
			// Only the command position is translated. A flag with the same
			// spelling inside a native subcommand (for example
			// "xray uninstall --purge") belongs to that subcommand.
			return args
		}
		mapped := translateLegacyHead(a, args[i+1:])
		out := append([]string{}, args[:i]...)
		return append(out, mapped...)
	}
	return args
}

func translateLegacyHead(head string, rest []string) []string {
	replacement := func(prefix ...string) []string {
		out := append([]string{}, prefix...)
		return append(out, rest...)
	}
	switch head {
	case "-1", "--install-tls":
		return replacement("xray", "install", "--mode", "tls")
	case "-2", "--install-reality":
		return replacement("xray", "install", "--mode", "reality")
	case "-3", "--install-none":
		return replacement("xray", "install", "--mode", "none")
	case "-4", "--install-xtls":
		// XTLS ONLY was removed; fail with a clear usage error instead of the
		// generic unknown-command reply.
		return replacement("xray", "install", "--mode", "xtls-removed")
	case "--install-relay":
		return replacement("xray", "relay")
	case "-cu", "--cert-update":
		return replacement("xray", "cert", "renew")
	case "-cau", "--cert-auto-update":
		return replacement("xray", "cert", "auto-update")
	case "-cs", "--cert-status":
		return replacement("xray", "cert", "status")
	case "-au", "--auto-update":
		return replacement("schedule", "install", "--auto-update")
	case "-u", "--update":
		// On a native Go install the manager binary replaces the shell script,
		// so the legacy "update script" entry runs the signed self-update.
		return replacement("update", "apply", "--script")
	case "-uu", "--uuid-reset":
		return replacement("xray", "config", "edit", "--uuid5")
	case "-x", "--xray-update":
		return replacement("update", "xray")
	case "-n", "--nginx-update":
		return replacement("update", "nginx")
	case "-xa", "--xray-access", "--access-log":
		return replacement("xray", "logs", "show", "--kind", "access", "--follow")
	case "-xe", "--xray-error", "--error-log":
		return replacement("xray", "logs", "show", "--kind", "error", "--follow")
	case "-c", "--clean-logs":
		return replacement("xray", "logs", "clean")
	case "-f", "--set-fail2ban":
		return replacement("fail2ban", "install")
	case "--fail2ban-list":
		return replacement("fail2ban", "banned")
	case "--fail2ban-unban":
		return legacyPairReplacement([]string{"fail2ban", "unban"}, rest)
	case "--fail2ban-trust-add":
		return legacyPairReplacement([]string{"fail2ban", "trust", "add"}, rest)
	case "--fail2ban-trust-del":
		return legacyPairReplacement([]string{"fail2ban", "trust", "del"}, rest)
	case "-tb", "--traffic-blocker":
		return replacement("xray", "block", "status")
	case "--stats":
		return replacement("stats")
	case "--stats-reset":
		return replacement("stats", "reset")
	case "--stats-watch":
		// Bash optionally takes a refresh interval in seconds.
		if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
			if _, err := menuAtoi(rest[0]); err == nil {
				out := []string{"stats", "--watch", "--interval", rest[0]}
				return append(out, rest[1:]...)
			}
		}
		return replacement("stats", "--watch")
	case "--backup":
		return replacement("backup", "create")
	case "--restore":
		return replacement("backup", "restore")
	case "--purge":
		return replacement("xray", "uninstall", "--purge")
	case "--uninstall":
		return replacement("xray", "uninstall")
	case "--rill-agent-status":
		return replacement("rill", "status")
	case "--rill-agent-install":
		return replacement("rill", "install")
	case "--rill-agent-uninstall":
		return replacement("rill", "uninstall", "--yes")
	case "--rill-agent-diagnose":
		return replacement("rill", "diagnose")
	case "--rill-agent-timeline":
		return replacement("rill", "timeline")
	case "--rill-agent-verify":
		return replacement("rill", "verify")
	case "--rill-agent-safe-disable":
		return replacement("rill", "mode", "safe-disabled")
	case "--rill-agent-auto-status":
		return replacement("rill", "auto", "status")
	case "--rill-agent-route-stage":
		return replacement("rill", "route-stage")
	case "--rill-agent-auto-confirm":
		return replacement("rill", "auto", "confirm")
	case "--rill-agent-auto-revoke":
		return replacement("rill", "auto", "revoke")
	case "--rill-agent-fuse-ack":
		return replacement("rill", "fuse-ack")
	case "--service-start":
		return replacement("service", "start")
	case "--service-stop":
		return replacement("service", "stop")
	case "--service-restart":
		return replacement("service", "restart")
	}
	return append([]string{head}, rest...)
}

// legacyPairReplacement maps Bash's positional `<jail> <ip>` fail2ban
// arguments onto the native flag form.
func legacyPairReplacement(prefix, rest []string) []string {
	out := append([]string{}, prefix...)
	if len(rest) > 0 {
		out = append(out, "--jail", rest[0])
	}
	if len(rest) > 1 {
		out = append(out, "--ip", rest[1])
	}
	return append(out, rest[2:]...)
}

// isLegacyAlias reports whether head is one of the translated Bash flags.
func isLegacyAlias(head string) bool {
	switch head {
	case "-1", "--install-tls", "-2", "--install-reality", "-3", "--install-none",
		"-4", "--install-xtls", "--install-relay", "-cu", "--cert-update",
		"-cau", "--cert-auto-update", "-cs", "--cert-status", "-au", "--auto-update",
		"-u", "--update", "-uu", "--uuid-reset",
		"-x", "--xray-update", "-n", "--nginx-update",
		"-xa", "--xray-access", "--access-log", "-xe", "--xray-error", "--error-log",
		"-c", "--clean-logs", "-f", "--set-fail2ban", "--fail2ban-list",
		"--fail2ban-unban", "--fail2ban-trust-add", "--fail2ban-trust-del",
		"-tb", "--traffic-blocker", "--stats", "--stats-reset", "--stats-watch", "--backup", "--restore", "--purge", "--uninstall",
		"--rill-agent-status", "--rill-agent-install", "--rill-agent-uninstall",
		"--rill-agent-diagnose", "--rill-agent-timeline", "--rill-agent-verify",
		"--rill-agent-safe-disable", "--rill-agent-auto-status", "--rill-agent-route-stage",
		"--rill-agent-auto-confirm", "--rill-agent-auto-revoke", "--rill-agent-fuse-ack",
		"--service-start", "--service-stop", "--service-restart":
		return true
	}
	return false
}
