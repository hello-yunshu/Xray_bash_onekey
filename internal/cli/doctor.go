package cli

import (
	"context"
	"fmt"
	"io"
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
	{"layout", "managed directories are present"}:                 "cli.doctor.check.layoutPresent",
	{"layout", "managed layout is missing"}:                       "cli.doctor.check.layoutMissing",
	{"metadata", "manager metadata is readable"}:                  "cli.doctor.check.metadataReadable",
	{"metadata", "manager metadata is not readable"}:              "cli.doctor.check.metadataUnreadable",
	{"runtime-config", "runtime config is missing"}:               "cli.doctor.check.runtimeMissing",
	{"runtime-config", "runtime config is not readable"}:          "cli.doctor.check.runtimeUnreadable",
	{"runtime-config", "runtime config is not valid JSON"}:        "cli.doctor.check.runtimeInvalidJSON",
	{"validator", "xray accepted the runtime config"}:             "cli.doctor.check.validatorAccepted",
	{"validator", "xray rejected the runtime config"}:             "cli.doctor.check.validatorRejected",
	{"permissions", "config and key permissions are restrictive"}: "cli.doctor.check.permissionsRestrictive",
	{"certificate", "no managed certificate to check"}:            "cli.doctor.check.certificateNone",
	{"certificate", "managed certificate is valid"}:               "cli.doctor.check.certificateValid",
	{"certificate", "managed certificate has expired"}:            "cli.doctor.check.certificateExpired",
	{"nginx", "managed nginx is not installed"}:                   "cli.doctor.check.nginxMissing",
	{"nginx", "managed nginx config is missing"}:                  "cli.doctor.check.nginxConfigMissing",
	{"nginx", "nginx rejected the managed config"}:                "cli.doctor.check.nginxRejected",
	{"nginx", "nginx accepted the managed config"}:                "cli.doctor.check.nginxAccepted",
	{"services", "owned units are active"}:                        "cli.doctor.check.servicesActive",
	{"backup", "no backup is available"}:                          "cli.doctor.check.backupNone",
	{"disk", "enough free disk space"}:                            "cli.doctor.check.diskEnough",
	{"geodata", "geo assets are present"}:                         "cli.doctor.check.geodataPresent",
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
