package cli

import (
	"context"
	"fmt"
	"strconv"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/change"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/deploy"
)

// xrayNginxFiles owns generic Nginx include-file management for .serverNames
// and *Servers fragments, using the same nginx -t validation and rollback as
// balance/guard.
func xrayNginxFiles(ctx context.Context, opts Options, cfg config, args []string) int {
	if len(args) == 0 {
		return usage(opts, cfg.lang, "help")
	}
	action, rest := args[0], args[1:]
	cfg.json = cfg.json || hasFlag(rest, "--json")
	switch action {
	case "list":
		files, err := deploy.ListNginxFiles(cfg.root)
		if err != nil {
			return fail(opts, cfg, err)
		}
		if cfg.json {
			return writeJSON(opts, files)
		}
		for _, f := range files {
			fmt.Fprintf(opts.Out, "%s\t%s\t%s\n", f.Name, f.Kind, f.Content)
		}
		return 0
	case "write", "add-server-name", "add-upstream":
		if action == "add-upstream" && flagValue(rest, "--host") != "" {
			port, err := strconv.Atoi(flagValue(rest, "--port"))
			if err != nil || port < 1 || port > 65535 {
				return fail(opts, cfg, &change.UsageError{Msg: "--port is required and must be 1-65535"})
			}
			weight := 0
			if raw := flagValue(rest, "--weight"); raw != "" {
				parsed, err := strconv.Atoi(raw)
				if err != nil || parsed < 1 || parsed > 1000 {
					return fail(opts, cfg, &change.UsageError{Msg: "--weight must be 1-1000"})
				}
				weight = parsed
			}
			files, path, firewallPort, warnings, err := deploy.AddUpstreamFragment(ctx, deploy.UpstreamFragmentSpec{
				Root: cfg.root, AllowContainerWrites: hasFlag(rest, "--container"),
				Upstream: flagValue(rest, "--upstream"), Host: flagValue(rest, "--host"),
				Port: port, Weight: weight, ManageFirewall: hasFlag(rest, "--firewall"),
			})
			if err != nil {
				return fail(opts, cfg, err)
			}
			if cfg.json {
				return writeJSON(opts, map[string]any{"files": files, "file": path, "firewallPort": firewallPort, "warnings": warnings})
			}
			fmt.Fprintf(opts.Out, "written=%s files=%d\n", path, len(files))
			for _, w := range warnings {
				fmt.Fprintf(opts.Out, "warning=%s\n", w)
			}
			return 0
		}
		spec := deploy.NginxFileSpec{
			Root: cfg.root, AllowContainerWrites: hasFlag(rest, "--container"),
			Name: flagValue(rest, "--name"), Upstream: flagValue(rest, "--upstream"),
			Content: flagValue(rest, "--content"),
		}
		if action == "add-server-name" && spec.Name == "" {
			return fail(opts, cfg, &change.UsageError{Msg: "--name is required"})
		}
		if action == "add-server-name" && spec.Upstream == "" {
			spec.Upstream = "reality"
		}
		if action == "add-server-name" && len(spec.Name) > 0 && !hasSuffixAny(spec.Name, []string{".serverNames"}) {
			spec.Name += ".serverNames"
		}
		files, path, warnings, err := deploy.WriteNginxFragment(ctx, spec)
		if err != nil {
			return fail(opts, cfg, err)
		}
		if cfg.json {
			return writeJSON(opts, map[string]any{"files": files, "file": path, "warnings": warnings})
		}
		fmt.Fprintf(opts.Out, "written=%s files=%d\n", path, len(files))
		for _, w := range warnings {
			fmt.Fprintf(opts.Out, "warning=%s\n", w)
		}
		return 0
	case "remove":
		files, path, warnings, err := deploy.RemoveNginxFragment(ctx, deploy.NginxFileSpec{
			Root: cfg.root, AllowContainerWrites: hasFlag(rest, "--container"), Name: flagValue(rest, "--name"),
		})
		if err != nil {
			return fail(opts, cfg, err)
		}
		if cfg.json {
			return writeJSON(opts, map[string]any{"files": files, "removed": path, "warnings": warnings})
		}
		fmt.Fprintf(opts.Out, "removed=%s files=%d\n", path, len(files))
		for _, w := range warnings {
			fmt.Fprintf(opts.Out, "warning=%s\n", w)
		}
		return 0
	}
	return usage(opts, cfg.lang, "help")
}

func hasSuffixAny(s string, suffixes []string) bool {
	for _, x := range suffixes {
		if len(s) >= len(x) && s[len(s)-len(x):] == x {
			return true
		}
	}
	return false
}
