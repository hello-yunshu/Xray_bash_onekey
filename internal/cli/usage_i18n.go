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
// Everything that is not listed here is printed verbatim. That covers the
// messages the go-parity suite pins (`unknown flag`, `stats query requires
// root`, `runtime config is not valid JSON`, `stats query failed*`, `qrencode is
// not installed`, `no Go release channel …`, `invalid --timeout`), key=value
// rows, JSON fields, exit codes and copyable commands — translating those would
// change a contract instead of a message.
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
}

// usageMessagePrefixes covers the texts that carry a value the translation must
// keep in place rather than swallow.
var usageMessagePrefixes = []struct{ prefix, key string }{
	{"cannot combine --from-config with ", "cli.usage.fromConfigConflict"},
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
	return message
}
