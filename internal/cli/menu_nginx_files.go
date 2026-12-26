package cli

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/deploy"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

// menuNginxFilesTask exposes the existing `xray nginx-files` and balance CLI
// through the configuration menu (N-01/N-03/N-17). Every write is dispatched
// to the same transactional CLI core instead of duplicating file or firewall
// logic in the menu.
func menuNginxFilesTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice) {
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		files, err := deploy.ListNginxFiles(cfg.root)
		if err != nil {
			menuNetworkTaskError(ctx, scanner, opts, cfg, selected, err, nil)
			return
		}
		rows := []menuRow{}
		if len(files) == 0 {
			rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.nginxFiles.empty"), Wrap: true})
		}
		for _, f := range files {
			line := strings.TrimSpace(f.Content)
			if line == "" {
				line = "-"
			}
			rows = append(rows, menuRow{Text: f.Name + "  [" + strings.TrimPrefix(f.Kind, ".") + "]  " + line, Wrap: true})
		}
		action := menuShowResult(ctx, scanner, opts, cfg, menuPage{
			Title:      i18n.T(cfg.lang, "menu.action.nginxFiles"),
			Breadcrumb: i18n.T(cfg.lang, "menu.ia.balance"),
			Summary:    rows,
		}, []menuResultOption{
			{Key: "1", LabelKey: "menu.nginxFiles.refresh"},
			{Key: "2", LabelKey: "menu.nginxFiles.createServerName"},
			{Key: "3", LabelKey: "menu.nginxFiles.addUpstream"},
			{Key: "4", LabelKey: "menu.nginxFiles.edit"},
			{Key: "5", LabelKey: "menu.nginxFiles.delete"},
			{Key: "6", LabelKey: "menu.action.balance"},
			{Key: "7", LabelKey: "menu.action.balanceAdd"},
			{Key: "8", LabelKey: "menu.action.balanceRemove"},
			{Key: "9", LabelKey: "menu.edit.field.serverName"},
		}, "menu.back")
		switch action {
		case "1":
			continue
		case "2":
			menuNginxCreateServerName(ctx, scanner, opts, cfg, selected)
		case "3":
			menuNginxAddUpstream(ctx, scanner, opts, cfg, selected)
		case "4":
			menuNginxEditFragment(ctx, scanner, opts, cfg, selected, files)
		case "5":
			menuNginxDeleteFragment(ctx, scanner, opts, cfg, selected, files)
		case "6":
			exec := menuNetworkDispatchCapture(ctx, opts, cfg, menuChoice{key: "menu.action.balance", cmd: "xray balance list", mode: "balance"}, nil, "")
			menuNetworkShowResult(ctx, scanner, opts, cfg, selected, exec.code, exec.report, exec.diagnostic)
		case "7":
			menuNetworkBalance(ctx, scanner, opts, cfg, menuChoice{key: "menu.action.balanceAdd", cmd: "xray balance add", mode: "balance-add"})
		case "8":
			menuNetworkBalance(ctx, scanner, opts, cfg, menuChoice{key: "menu.action.balanceRemove", cmd: "xray balance remove", mode: "balance-remove"})
		case "9":
			menuNginxEditServerNames(ctx, scanner, opts, cfg, selected)
		default:
			return
		}
	}
}

func menuNginxCreateServerName(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice) {
	host, ok := menuNetworkInput(ctx, scanner, opts, cfg, selected, "menu.nginxFiles.serverNamesPrompt", "", true, func(v string) string {
		if !xraycfg.ValidHostname(v) {
			return i18n.T(cfg.lang, "menu.network.balance.error.invalidHost", v)
		}
		return ""
	})
	if !ok {
		menuNetworkPauseCancelled(ctx, scanner, opts, cfg)
		return
	}
	upstream, ok := menuNetworkUpstream(ctx, scanner, opts, cfg)
	if !ok {
		menuNetworkPauseCancelled(ctx, scanner, opts, cfg)
		return
	}
	args := menuNetworkContainerArgs([]string{"--name", host, "--upstream", upstream})
	menuNetworkDispatchAndPause(ctx, scanner, opts, cfg, menuChoice{key: selected.key, cmd: "xray nginx-files add-server-name", mode: "nginx-files"}, args)
}

func menuNginxAddUpstream(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice) {
	upstream, ok := menuNetworkUpstream(ctx, scanner, opts, cfg)
	if !ok {
		menuNetworkPauseCancelled(ctx, scanner, opts, cfg)
		return
	}
	host, ok := menuNetworkInput(ctx, scanner, opts, cfg, selected, "menu.network.balance.host", "", true, func(v string) string {
		plain := strings.Trim(v, "[]")
		if !xraycfg.ValidHostname(plain) && !validIPLiteral(plain) {
			return i18n.T(cfg.lang, "menu.network.balance.error.invalidHost", v)
		}
		return ""
	})
	if !ok {
		menuNetworkPauseCancelled(ctx, scanner, opts, cfg)
		return
	}
	portRaw, ok := menuNetworkInput(ctx, scanner, opts, cfg, selected, "menu.network.balance.port", "", true, menuNetworkValidatePort(cfg))
	if !ok {
		menuNetworkPauseCancelled(ctx, scanner, opts, cfg)
		return
	}
	weightRaw, ok := menuNetworkInput(ctx, scanner, opts, cfg, selected, "menu.network.balance.weight", "50", false, func(v string) string {
		if v == "" {
			return ""
		}
		w, err := strconv.Atoi(v)
		if err != nil || w < 1 || w > 1000 {
			return i18n.T(cfg.lang, "menu.network.balance.weightInvalid")
		}
		return ""
	})
	if !ok {
		menuNetworkPauseCancelled(ctx, scanner, opts, cfg)
		return
	}
	port, _ := strconv.Atoi(portRaw)
	if strings.TrimSpace(weightRaw) == "" {
		weightRaw = "50"
	}
	firewall := menuConfirmText(ctx, scanner, opts, cfg, i18n.T(cfg.lang, "menu.nginxFiles.firewallConfirm", strconv.Itoa(port)))
	args := []string{"--upstream", upstream, "--host", host, "--port", strconv.Itoa(port), "--weight", strings.TrimSpace(weightRaw)}
	if firewall {
		args = append(args, "--firewall")
	}
	args = menuNetworkContainerArgs(args)
	menuNetworkDispatchAndPause(ctx, scanner, opts, cfg, menuChoice{key: selected.key, cmd: "xray nginx-files add-upstream", mode: "nginx-files"}, args)
}

func menuNginxPickFragment(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, files []deploy.NginxFragmentFile) (deploy.NginxFragmentFile, bool) {
	if len(files) == 0 {
		menuNetworkTaskError(ctx, scanner, opts, cfg, menuChoice{key: "menu.action.nginxFiles"}, fmt.Errorf("%s", i18n.T(cfg.lang, "menu.nginxFiles.empty")), nil)
		return deploy.NginxFragmentFile{}, false
	}
	prompt := i18n.T(cfg.lang, "menu.nginxFiles.select")
	fmt.Fprintf(opts.Out, "%s\n", prompt)
	choices := map[string]string{}
	for i, f := range files {
		fmt.Fprintf(opts.Out, "%d  %s\n", i+1, f.Name)
		choices[strconv.Itoa(i+1)] = strconv.Itoa(i)
	}
	fmt.Fprintf(opts.Out, "0  %s\n", i18n.T(cfg.lang, "menu.cancel"))
	raw, ok := menuReadMappedOption(ctx, scanner, opts, cfg, prompt, choices)
	if !ok {
		return deploy.NginxFragmentFile{}, false
	}
	index, _ := strconv.Atoi(raw)
	return files[index], true
}

func menuNginxEditFragment(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice, files []deploy.NginxFragmentFile) {
	fragment, ok := menuNginxPickFragment(ctx, scanner, opts, cfg, files)
	if !ok {
		menuNetworkPauseCancelled(ctx, scanner, opts, cfg)
		return
	}
	var args []string
	if fragment.Kind == ".serverNames" {
		base := strings.TrimSuffix(fragment.Name, fragment.Kind)
		upstream, ok := menuNetworkUpstream(ctx, scanner, opts, cfg)
		if !ok {
			menuNetworkPauseCancelled(ctx, scanner, opts, cfg)
			return
		}
		args = []string{"--name", base, "--upstream", upstream}
		args = menuNetworkContainerArgs(args)
		menuNetworkDispatchAndPause(ctx, scanner, opts, cfg, menuChoice{key: selected.key, cmd: "xray nginx-files add-server-name", mode: "nginx-files"}, args)
		return
	}
	content, ok := menuNetworkInput(ctx, scanner, opts, cfg, selected, "menu.nginxFiles.editContent", "", true, func(v string) string {
		v = strings.TrimSpace(v)
		if strings.ContainsAny(v, "\r\n") || !strings.HasPrefix(v, "server ") || !strings.HasSuffix(v, ";") {
			return i18n.T(cfg.lang, "menu.nginxFiles.contentInvalid")
		}
		return ""
	})
	if !ok {
		menuNetworkPauseCancelled(ctx, scanner, opts, cfg)
		return
	}
	args = menuNetworkContainerArgs([]string{"--name", fragment.Name, "--content", strings.TrimSpace(content) + "\n"})
	menuNetworkDispatchAndPause(ctx, scanner, opts, cfg, menuChoice{key: selected.key, cmd: "xray nginx-files write", mode: "nginx-files"}, args)
}

func menuNginxDeleteFragment(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice, files []deploy.NginxFragmentFile) {
	fragment, ok := menuNginxPickFragment(ctx, scanner, opts, cfg, files)
	if !ok {
		menuNetworkPauseCancelled(ctx, scanner, opts, cfg)
		return
	}
	if !menuConfirmText(ctx, scanner, opts, cfg, i18n.T(cfg.lang, "menu.nginxFiles.deleteConfirm", fragment.Name)) {
		menuRenderCancelled(opts, cfg)
		menuPauseAfterOutput(ctx, scanner, opts, cfg)
		return
	}
	args := menuNetworkContainerArgs([]string{"--name", fragment.Name})
	menuNetworkDispatchAndPause(ctx, scanner, opts, cfg, menuChoice{key: selected.key, cmd: "xray nginx-files remove", mode: "nginx-files"}, args)
}

func menuNginxEditServerNames(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice) {
	host, ok := menuNetworkInput(ctx, scanner, opts, cfg, selected, "menu.nginxFiles.serverNamesPrompt", "", true, func(v string) string {
		if !xraycfg.ValidHostname(v) {
			return i18n.T(cfg.lang, "menu.network.balance.error.invalidHost", v)
		}
		return ""
	})
	if !ok {
		menuNetworkPauseCancelled(ctx, scanner, opts, cfg)
		return
	}
	if !menuConfirmText(ctx, scanner, opts, cfg, i18n.T(cfg.lang, "menu.nginxFiles.serverNamesConfirm", host)) {
		menuRenderCancelled(opts, cfg)
		menuPauseAfterOutput(ctx, scanner, opts, cfg)
		return
	}
	args := menuNetworkContainerArgs([]string{"--server-names", host, "--yes"})
	menuNetworkDispatchAndPause(ctx, scanner, opts, cfg, menuChoice{key: selected.key, cmd: "xray config edit", mode: "config-edit"}, args)
}

func validIPLiteral(s string) bool {
	return net.ParseIP(s) != nil
}
