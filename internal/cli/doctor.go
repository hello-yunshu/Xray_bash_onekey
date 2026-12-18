package cli

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/doctor"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

// doctorCommand runs read-only diagnostics and uses exit 1 for a failed check
// so monitoring can alert without parsing text.
func doctorCommand(ctx context.Context, opts Options, cfg config, paths host.Paths, args []string) int {
	if rc, ok := checkFlags(opts, cfg, args, "doctor"); ok && rc != 0 {
		return rc
	}
	cfg.json = cfg.json || hasFlag(args, "--json")
	probeURL := flagValue(args, "--probe-url")
	if hasFlag(args, "--client-probe") && strings.TrimSpace(probeURL) == "" {
		fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.doctor.clientProbeNeedsURL"))
		return 2
	}
	report := doctor.RunWith(ctx, paths.Root, doctor.Options{
		Deep:        hasFlag(args, "--deep"),
		ClientProbe: hasFlag(args, "--client-probe"),
		ProbeURL:    probeURL,
		ProbeExpect: flagValue(args, "--probe-expect"),
	})
	if cfg.json {
		if rc := writeJSON(opts, report); rc != 0 {
			return rc
		}
	} else {
		writeDoctorHumanReport(opts.Out, cfg.lang, report)
	}
	if !report.Healthy {
		return 1
	}
	return 0
}

func writeDoctorHumanReport(out io.Writer, lang string, report doctor.Report) {
	for _, c := range report.Checks {
		message := localizedDoctorCheckMessage(lang, c.ID, c.Message)
		fmt.Fprintf(out, "[%s] %-16s %s", statusLabel(c.Status), c.ID, message)
		if c.Detail != "" {
			fmt.Fprintf(out, " (%s)", c.Detail)
		}
		fmt.Fprintln(out)
		if c.Suggestion != "" {
			suggestion := localizedDoctorSuggestion(lang, c.Suggestion)
			fmt.Fprint(out, i18n.T(lang, "cli.doctor.suggestionLine", suggestion))
		}
	}
	if len(report.Limitations) > 0 {
		fmt.Fprintln(out, i18n.T(lang, "cli.doctor.limitationsTitle"))
		for _, limitation := range report.Limitations {
			fmt.Fprintf(out, "  - %s\n", localizedDoctorLimitation(lang, limitation))
		}
	}
	fmt.Fprintf(out, "summary: pass=%d warn=%d fail=%d unknown=%d skipped=%d\n",
		report.Summary.OK, report.Summary.Warn, report.Summary.Fail,
		report.Summary.Unknown, report.Summary.Skip)
	fmt.Fprintf(out, "evidence-level: %s\n", report.EvidenceLevel)
}

func statusLabel(s doctor.Status) string {
	switch s {
	case doctor.StatusOK:
		return "PASS"
	case doctor.StatusWarn:
		return "WARN"
	case doctor.StatusFail:
		return "FAIL"
	case doctor.StatusUnknown:
		return "UNKNOWN"
	case doctor.StatusSkip:
		return "SKIPPED"
	default:
		return strings.ToUpper(string(s))
	}
}

type doctorMessageIdentity struct {
	id      string
	message string
}

// These identities deliberately include both check ID and the original English
// message. The doctor package keeps producing that stable message for JSON; only
// the human CLI looks up a translation. Dynamic and unmapped findings fall back
// to the original text instead of being guessed from a prefix.
var doctorCheckMessageKeys = map[doctorMessageIdentity]string{
	{"layout", "managed directories are present"}:                                      "cli.doctor.check.layoutPresent",
	{"layout", "managed layout is missing"}:                                            "cli.doctor.check.layoutMissing",
	{"metadata", "manager metadata is readable"}:                                       "cli.doctor.check.metadataReadable",
	{"metadata", "manager metadata is not readable"}:                                   "cli.doctor.check.metadataUnreadable",
	{"runtime-config", "runtime config is missing"}:                                    "cli.doctor.check.runtimeMissing",
	{"runtime-config", "runtime config is not readable"}:                               "cli.doctor.check.runtimeUnreadable",
	{"runtime-config", "runtime config is not valid JSON"}:                             "cli.doctor.check.runtimeInvalidJSON",
	{"validator", "xray accepted the runtime config"}:                                  "cli.doctor.check.validatorAccepted",
	{"validator", "xray rejected the runtime config"}:                                  "cli.doctor.check.validatorRejected",
	{"permissions", "config and key permissions are restrictive"}:                      "cli.doctor.check.permissionsRestrictive",
	{"certificate", "no managed certificate to check"}:                                 "cli.doctor.check.certificateNone",
	{"certificate", "managed certificate is valid"}:                                    "cli.doctor.check.certificateValid",
	{"certificate", "managed certificate has expired"}:                                 "cli.doctor.check.certificateExpired",
	{"nginx", "managed nginx is not installed"}:                                        "cli.doctor.check.nginxMissing",
	{"nginx", "managed nginx config is missing"}:                                       "cli.doctor.check.nginxConfigMissing",
	{"nginx", "nginx rejected the managed config"}:                                     "cli.doctor.check.nginxRejected",
	{"nginx", "nginx accepted the managed config"}:                                     "cli.doctor.check.nginxAccepted",
	{"services", "owned units are active"}:                                             "cli.doctor.check.servicesActive",
	{"backup", "no backup is available"}:                                               "cli.doctor.check.backupNone",
	{"disk", "enough free disk space"}:                                                 "cli.doctor.check.diskEnough",
	{"geodata", "geo assets are present"}:                                              "cli.doctor.check.geodataPresent",
	{"root", "root cannot be resolved"}:                                                "cli.doctor.check.rootUnresolved",
	{"runtime-config", "inbound port is out of range"}:                                 "cli.doctor.check.runtimePortRange",
	{"runtime-config", "two inbounds share a port"}:                                    "cli.doctor.check.runtimePortShared",
	{"runtime-config", "runtime config differs from the last recorded hash"}:           "cli.doctor.check.runtimeHashDrift",
	{"runtime-config", "runtime config parses; validator not installed"}:               "cli.doctor.check.runtimeParsesNoValidator",
	{"permissions", "runtime config missing, permissions not checked"}:                 "cli.doctor.check.permissionsSkippedMissing",
	{"permissions", "runtime config stat failed"}:                                      "cli.doctor.check.permissionsStatFailed",
	{"permissions", "runtime config is world-accessible"}:                              "cli.doctor.check.permissionsWorld",
	{"permissions", "private key is world-accessible"}:                                 "cli.doctor.check.privateWorld",
	{"permissions", "private key is accessible beyond its owner"}:                      "cli.doctor.check.privateGroup",
	{"certificate", "managed certificate is not PEM"}:                                  "cli.doctor.check.certificateNotPEM",
	{"certificate", "managed certificate cannot be parsed"}:                            "cli.doctor.check.certificateParse",
	{"certificate", "certificate does not cover the recorded server name(s)"}:          "cli.doctor.check.certificateSAN",
	{"certificate", "managed certificate expires within 30 days"}:                      "cli.doctor.check.certificateDue",
	{"connectivity", "runtime config missing, connectivity not probed"}:                "cli.doctor.check.connectivityMissing",
	{"connectivity", "runtime config unreadable, connectivity not probed"}:             "cli.doctor.check.connectivityUnreadable",
	{"connectivity", "runtime config is not valid JSON, connectivity not probed"}:      "cli.doctor.check.connectivityInvalidJSON",
	{"connectivity", "no inbound to probe"}:                                            "cli.doctor.check.connectivityNoInbound",
	{"services", "sandbox root: host units are not queried"}:                           "cli.doctor.check.servicesSandbox",
	{"services", "unit state is unavailable"}:                                          "cli.doctor.check.servicesUnavailable",
	{"backup", "the newest backup is older than 30 days"}:                              "cli.doctor.check.backupOld",
	{"disk", "disk usage is unavailable"}:                                              "cli.doctor.check.diskUnavailable",
	{"disk", "less than 512 MiB free"}:                                                 "cli.doctor.check.disk512",
	{"disk", "less than 1 GiB free"}:                                                   "cli.doctor.check.disk1G",
	{"lock", "no update lock is held"}:                                                 "cli.doctor.check.lockNone",
	{"lock", "cannot test the update lock"}:                                            "cli.doctor.check.lockUnknown",
	{"lock", "a stale update lock file exists"}:                                        "cli.doctor.check.lockStaleFile",
	{"lock", "a stale update lock exists"}:                                             "cli.doctor.check.lockStale",
	{"lock", "an update lock is currently held"}:                                       "cli.doctor.check.lockHeld",
	{"geodata", "geo assets are missing"}:                                              "cli.doctor.check.geodataMissing",
	{"service-access", "service account xray is not present"}:                          "cli.doctor.check.serviceaccess.serviceAccountMissing",
	{"service-access", "su is unavailable, readability not proven"}:                    "cli.doctor.check.serviceaccess.suUnavailable",
	{"service-access", "no runtime config to read"}:                                    "cli.doctor.check.serviceaccess.runtimeMissing",
	{"service-access", "could not test readability as the service account"}:            "cli.doctor.check.serviceaccess.readabilityUnknown",
	{"service-access", "service account cannot read the runtime config"}:               "cli.doctor.check.serviceaccess.cannotRead",
	{"service-access", "service account can read the committed config"}:                "cli.doctor.check.serviceaccess.canRead",
	{"client-probe", "no probe URL supplied; the real-client layer was not exercised"}: "cli.doctor.check.clientprobe.noURL",
	{"client-probe", "runtime config missing, client probe not run"}:                   "cli.doctor.check.clientprobe.runtimeMissing",
	{"client-probe", "runtime config unreadable, client probe not run"}:                "cli.doctor.check.clientprobe.runtimeUnreadable",
	{"client-probe", "cannot build a client from the runtime config"}:                  "cli.doctor.check.clientprobe.buildClient",
	{"client-probe", "no user-bearing vless inbound to probe"}:                         "cli.doctor.check.clientprobe.noUserInbound",
	{"client-probe", "xray binary is not installed, client probe not run"}:             "cli.doctor.check.clientprobe.binaryMissing",
	{"client-probe", "a real client could not complete the request"}:                   "cli.doctor.check.clientprobe.requestFailed",
	{"client-probe", "the real client did not start; no request was attempted"}:        "cli.doctor.check.clientprobe.notStarted",
	{"relay-config", "managed relay fragment is missing"}:                              "cli.doctor.check.relayconfig.fragmentMissing",
	{"relay-config", "managed relay fragment is not understood"}:                       "cli.doctor.check.relayconfig.fragmentInvalid",
	{"relay-probe", "no probe URL supplied; the relay was not exercised"}:              "cli.doctor.check.relayprobe.noURL",
	{"relay-probe", "managed relay fragment is not readable"}:                          "cli.doctor.check.relayprobe.fragmentUnreadable",
	{"relay-probe", "cannot locate the relay listener"}:                                "cli.doctor.check.relayprobe.listenerMissing",
	{"relay-probe", "relay listener is not host:port"}:                                 "cli.doctor.check.relayprobe.listenerInvalid",
	{"relay-probe", "a real request through the relay failed"}:                         "cli.doctor.check.relayprobe.requestFailed",
	{"relay-probe", "the relay request was not started"}:                               "cli.doctor.check.relayprobe.notStarted",
}

var doctorCauseKeys = map[string]string{
	"the tunnel, the credential or the origin is not usable":                               "cli.doctor.cause.clientProbeUnusable",
	"the listener, the backend or the stream config is not usable":                         "cli.doctor.cause.relayProbeUnusable",
	"the probe origin, temporary client configuration or executable could not be prepared": "cli.doctor.cause.clientProbeNotStarted",
	"the probe origin or relay listener connection could not be prepared":                  "cli.doctor.cause.relayProbeNotStarted",
	"the process is not listening or a firewall drops the probe":                           "cli.doctor.cause.connectivityUnreachable",
	"the listener is not the expected TLS inbound":                                         "cli.doctor.cause.connectivityTLSMismatch",
	"doctor has no Xray client and must not fake a user-level success":                     "cli.doctor.cause.connectivityRealityNeedsClient",
}

func localizedDoctorCause(lang, cause string) string {
	if key, ok := doctorCauseKeys[cause]; ok {
		return i18n.T(lang, key)
	}
	return cause
}

var doctorSuggestionKeys = map[string]string{
	"run idleleo repair --dry-run to preview the reversible fix":                "cli.doctor.suggestion.repairDryRun",
	"run idleleo backup create":                                                 "cli.doctor.suggestion.backupCreate",
	"check the unit state and the listener; this check never restarts anything": "cli.doctor.suggestion.connectivity",
	"inspect the detail; this check never writes":                               "cli.doctor.suggestion.inspectDetail",
}

var doctorLimitationKeys = map[string]string{
	"certificate chain, SAN matching and expiry are read from the managed PEM; no public CA trust store is consulted":                                                    "cli.doctor.limitation.certificate",
	"an external origin, DNS and cloud security groups are outside this process; only what this host can reach is tested":                                                "cli.doctor.limitation.external",
	"a TCP connect or TLS handshake through a Reality inbound is not a user session; only --client-probe proves one":                                                     "cli.doctor.limitation.realityProbe",
	"a TLS listener probe proves the tunnel, not the public certificate chain":                                                                                           "cli.doctor.limitation.tlsProbe",
	"a relay node has no Xray inbound or user credential; its --client-probe is a real HTTP request through the Nginx stream and proves forwarding, not a VLESS session": "cli.doctor.limitation.relayProbe",
}

func localizedDoctorCheckMessage(lang, id, message string) string {
	if key, ok := doctorCheckMessageKeys[doctorMessageIdentity{id: id, message: message}]; ok {
		return i18n.T(lang, key)
	}
	if id == "services" {
		for _, unit := range []string{"xray", "nginx"} {
			if message == unit+" unit is not active" {
				return i18n.T(lang, "cli.doctor.check.serviceUnitInactive", unit)
			}
		}
	}
	if id == "connectivity" {
		for _, rule := range []struct{ suffix, key string }{
			{" is not reachable", "cli.doctor.check.connectivity.inboundUnreachable"},
			{" accepted TCP but not TLS", "cli.doctor.check.connectivity.inboundTLSFailed"},
			{" is TCP-reachable; Reality handshake needs a client", "cli.doctor.check.connectivity.realityNeedsClient"},
		} {
			if strings.HasSuffix(message, rule.suffix) {
				tag := strings.TrimSuffix(strings.TrimPrefix(message, "inbound "), rule.suffix)
				if tag != "" {
					return i18n.T(lang, rule.key, tag)
				}
			}
		}
		if strings.HasSuffix(message, " inbound(s) probed") {
			count := strings.TrimSuffix(message, " inbound(s) probed")
			if n, err := strconv.Atoi(count); err == nil {
				return i18n.T(lang, "cli.doctor.check.connectivity.probed", n)
			}
		}
	}
	if id == "backup" {
		if countText, rest, ok := strings.Cut(message, " backup entr(ies) found; newest "); ok {
			if count, err := strconv.Atoi(strings.TrimSpace(countText)); err == nil && count >= 0 && rest != "" {
				return i18n.T(lang, "cli.doctor.check.backup.countNewest", count, rest)
			}
		}
	}
	if id == "relay-config" {
		if backend, ok := strings.CutPrefix(message, "relay forwards to "); ok && backend != "" {
			return i18n.T(lang, "cli.doctor.check.relayconfig.forwards", backend)
		}
	}
	// Successful probe messages carry the loopback listener/backend as a
	// formatting argument. Translate the sentence and keep that value exact.
	for _, prefix := range []struct {
		id, prefix, key string
	}{
		{"client-probe", "a real client reached the origin through ", "cli.doctor.check.clientprobe.requestPassed"},
		{"relay-probe", "a real HTTP client reached the origin through the relay to ", "cli.doctor.check.relayprobe.requestPassed"},
	} {
		if id == prefix.id && strings.HasPrefix(message, prefix.prefix) {
			target := strings.TrimSpace(strings.TrimPrefix(message, prefix.prefix))
			return i18n.T(lang, prefix.key, target)
		}
	}
	return message
}

func localizedDoctorSuggestion(lang, suggestion string) string {
	if key, ok := doctorSuggestionKeys[suggestion]; ok {
		return i18n.T(lang, key)
	}
	return suggestion
}

func localizedDoctorLimitation(lang, limitation string) string {
	if key, ok := doctorLimitationKeys[limitation]; ok {
		return i18n.T(lang, key)
	}
	return limitation
}
