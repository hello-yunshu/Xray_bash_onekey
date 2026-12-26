package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/logging"
)

// mutatingSubcommands marks invocations that get an append-only file log
// record. Read-only queries stay quiet so status/show remain side-effect free.
var mutatingSubcommands = map[string]map[string]bool{
	"xray": {
		"install": true, "reinstall": true, "uninstall": true, "edit": true,
		"update": true, "block": true, "tls": true, "balance": true,
		"ws": true, "port": true, "email": true,
	},
	"change":    {"port": true, "uuid": true, "transport": true, "mode": true, "path": true, "email": true, "domain": true, "sni": true},
	"stats":     {"enable": true, "disable": true, "reset": true, "repair-listen": true, "cleanup-legacy": true},
	"service":   {"start": true, "stop": true, "restart": true, "reload": true},
	"schedule":  {"install": true, "remove": true, "cert-assert": true},
	"backup":    {"create": true},
	"bridge":    {"prepare": true, "activate": true, "deactivate": true, "rollback": true, "recover": true},
	"rill":      {"install": true, "uninstall": true, "mode": true, "route-stage": true, "auto": true, "fuse-ack": true, "reconcile": true, "refresh-main": true, "reconfigure": true},
	"fail2ban":  {"install": true, "uninstall": true},
	"update":    {"apply": true, "install": true},
	"uninstall": {"run": true},
	// Two-level families: `xray config edit|apply|rebaseline` mutate state and
	// must be logged even though `xray config validate|diff|overlay show` are
	// read-only and stay silent.
	"xray config": {"edit": true, "apply": true, "rebaseline": true},
}

func isMutatingInvocation(cmd string, args []string) bool {
	// Collect the leading subcommand words (stopping at the first flag) so a
	// two-level family such as `xray config apply` resolves through its full
	// path, then fall back to the single-level table.
	words := []string{cmd}
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		words = append(words, arg)
	}
	readOnly := map[string]bool{"validate": true, "diff": true, "show": true, "capabilities": true}
	for i := len(words); i >= 1; i-- {
		parent := strings.Join(words[:i-1], " ")
		subs := mutatingSubcommands[parent]
		if subs == nil {
			continue
		}
		leaf := words[i-1]
		if readOnly[leaf] {
			continue
		}
		if subs[leaf] {
			return true
		}
	}
	return false
}

// logInvocation appends one redacted operation record. Failures are reported
// once on stderr by the logging package and never change the command result.
func logInvocation(root, cmd string, args []string, rc int, errWriter io.Writer) {
	logger := logging.New(root, errWriter)
	defer logger.Close()
	if err := logger.Init(); err != nil {
		return
	}
	logger.Write("INFO", fmt.Sprintf("cmd=%s args=%s rc=%d", cmd, quoteLogArgs(args), rc))
}

func quoteLogArgs(args []string) string {
	if len(args) == 0 {
		return "[]"
	}
	parts := make([]string, 0, len(args))
	for _, a := range args {
		parts = append(parts, host.RedactDiagnostic(host.StripTerminalEscapes(a)))
	}
	return "[" + strings.Join(parts, " ") + "]"
}
