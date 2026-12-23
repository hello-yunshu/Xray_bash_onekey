package cli

import (
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

// usageMessageKeys maps the core's stable English argument-validation text to a
// catalog key. The English text stays the identifier on purpose: the core keeps
// emitting it, tests and logs keep comparing it, and only the operator-facing
// line is translated.
//
// Everything that is not listed here is printed verbatim. This includes
// unknown/dynamic diagnostics, key=value rows, JSON fields, exit codes and
// copyable commands. Stable product-authored usage prose should be added here
// or supplied from the catalog at its call site.
var usageMessageKeys = map[string]string{
	"refusing to overwrite existing file (use --force)":                                                                               "cli.usage.overwrite",
	"--private-key-file: file is empty":                                                                                               "cli.usage.privateKeyEmpty",
	"--private-key-file: file exceeds 4096 bytes":                                                                                     "cli.usage.privateKeyTooLarge",
	"--private-key and --private-key-file are mutually exclusive":                                                                     "cli.usage.privateKeyMutual",
	"--qr prints a terminal QR code and cannot be combined with --json":                                                               "cli.usage.qrJSON",
	"relay --target must be host:port":                                                                                                "cli.usage.relayTarget",
	"enabling the API on a real root requires --service so the service loads it":                                                      "cli.usage.apiRealRootService",
	"real-root changes require --service or --managed-systemd so the service reloads the committed config":                            "cli.usage.realRootService",
	"real-root changes require --service, --managed-systemd, or --experimental-hot for a running API":                                 "cli.usage.realRootServiceHot",
	"--managed-systemd is only available for real-root Xray user changes and cannot be combined with --service or --experimental-hot": "cli.usage.managedSystemdOnly",
	"port must be between 1 and 65535":                                                                                                "cli.usage.portRange",
	"inbound index out of range":                                                                                                      "cli.usage.inboundIndexRange",
	"inbound is not an object":                                                                                                        "cli.usage.inboundNotObject",
	"runtime config must be an object":                                                                                                "cli.usage.runtimeConfigObject",
	"usage: idleleo net overlap --left <ip,cidr> --right <ip,cidr>":                                                                   "cli.usage.netOverlapUsage",
	"--port must be between 1 and 65535":                                                                                              "cli.usage.netPortRange",
	"usage: idleleo xray reinstall restore --dir <backup>":                                                                            "cli.usage.reinstallRestoreUsage",
	"usage: idleleo rill candidate-guard --file <script>":                                                                             "cli.usage.rillCandidateGuardUsage",
	"usage: idleleo rill reconfigure enter|leave [--force]":                                                                           "cli.usage.rillReconfigureUsage",
	"usage: idleleo rill units [ensure] --payload <dir>":                                                                              "cli.usage.rillUnitsUsage",
	"usage: idleleo tcp base status|apply":                                                                                            "cli.usage.tcpBaseUsage",
	"usage: idleleo xray block geo status|manifest|heal|cleanup-cron|reset":                                                           "cli.usage.geoUsage",
	"--fault is only permitted with a disposable sandbox --root":                                                                      "cli.usage.faultSandboxOnly",
}

// usageMessagePrefixes covers the texts that carry a value the translation must
// keep in place rather than swallow.
var usageMessagePrefixes = []struct{ prefix, key string }{
	{"cannot combine --from-config with ", "cli.usage.fromConfigConflict"},
	{"deactivate identity archive already exists; refusing to overwrite ", "cli.usage.deactivateArchiveExists"},
	{"hand-back completed but identity sidecar could not be archived; remove it manually after verifying the entry is correct: ", "cli.usage.identityArchiveFailed"},
}

// localizedUsageMessage returns the operator-facing form of one argument
// validation message. Unknown text is returned unchanged, so an unmapped or
// dynamically built message keeps the exact bytes its callers expect.
func localizedUsageMessage(lang, message string) string {
	if key, ok := usageMessageKeys[message]; ok {
		return i18n.T(lang, key)
	}
	// Every port and index parser builds "<flag> must be an integer", so one key
	// carries the whole family instead of one key per flag name.
	if flag, ok := strings.CutSuffix(message, " must be an integer"); ok {
		return i18n.T(lang, "cli.usage.mustBeInteger", flag)
	}
	for _, rule := range usageMessagePrefixes {
		if rest, ok := strings.CutPrefix(message, rule.prefix); ok {
			return i18n.T(lang, rule.key, rest)
		}
	}
	// Unmapped core validation/state errors keep their exact English detail for
	// troubleshooting, but no longer appear as the only operator-facing text.
	// The stable summary is catalog-localized; JSON and error identity remain
	// untouched because this is presentation-only at the CLI boundary.
	return i18n.T(lang, "cli.usage.rawWithLocalizedSummary", message)
}
