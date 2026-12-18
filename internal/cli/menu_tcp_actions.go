package cli

import (
	"bufio"
	"context"
	"errors"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/tcpcfg"
)

type menuTCPActionService interface {
	Plan(profile string) (tcpcfg.Plan, error)
	Apply(profile string) (tcpcfg.Result, error)
	Rollback() (tcpcfg.Result, error)
}

var menuTCPActionManager = func(cfg config) (menuTCPActionService, error) {
	return tcpcfg.New(cfg.root)
}

func runMenuTCPActionTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice) bool {
	routeID := menuRouteID(selected)
	if routeID != "tcp-plan" && routeID != "tcp-apply" && routeID != "tcp-rollback" {
		return false
	}
	service, err := menuTCPActionManager(cfg)
	if err != nil {
		menuMaintenanceReportFailure(ctx, scanner, opts, cfg, selected.key, "menu.tcp.plan.unavailable")
		return true
	}
	switch routeID {
	case "tcp-plan":
		menuTCPPlanTask(ctx, scanner, opts, cfg, selected, service)
	case "tcp-apply":
		menuTCPApplyTask(ctx, scanner, opts, cfg, selected, service)
	case "tcp-rollback":
		menuTCPRollbackTask(ctx, scanner, opts, cfg, selected, service)
	}
	return true
}

func menuTCPPlanTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice, service menuTCPActionService) {
	for ctx.Err() == nil {
		cfg = menuSessionConfig(cfg)
		plan, err := service.Plan(tcpcfg.ProfileBBRFQ)
		if err != nil {
			menuMaintenanceReportFailure(ctx, scanner, opts, cfg, selected.key, menuTCPPlanErrorKey(err))
			return
		}
		action, apply := menuTCPPlanPage(ctx, scanner, opts, cfg, selected, plan, false)
		if apply {
			menuTCPConfirmedApply(ctx, scanner, opts, cfg, selected, service, plan)
			return
		}
		if action != "R" {
			return
		}
	}
}

func menuTCPApplyTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice, service menuTCPActionService) {
	plan, err := service.Plan(tcpcfg.ProfileBBRFQ)
	if err != nil {
		menuMaintenanceReportFailure(ctx, scanner, opts, cfg, selected.key, menuTCPPlanErrorKey(err))
		return
	}
	if menuTCPPlanBlocked(plan) {
		menuTCPPlanPage(ctx, scanner, opts, cfg, selected, plan, false)
		return
	}
	menuTCPConfirmedApply(ctx, scanner, opts, cfg, selected, service, plan)
}

func menuTCPPlanBlocked(plan tcpcfg.Plan) bool {
	return !plan.Supported || !plan.KernelSupportsBBR || len(plan.Conflicts) > 0 || plan.FileAction == "refuse"
}

func menuTCPPlanPage(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice, plan tcpcfg.Plan, confirm bool) (string, bool) {
	blocked := menuTCPPlanBlocked(plan)
	stateKey := "menu.tcp.plan.ready"
	tone := menuToneNormal
	switch {
	case !plan.Supported:
		stateKey, tone = "menu.tcp.plan.unsupported", menuToneWarning
	case blocked:
		stateKey, tone = "menu.tcp.plan.blocked", menuToneError
	case plan.Noop:
		stateKey, tone = "menu.tcp.plan.noop", menuToneMuted
	}
	var rows []menuRow
	if confirm {
		rows = []menuRow{{Text: i18n.T(cfg.lang, "menu.tcp.plan.confirmImpact"), Tone: menuToneWarning, Wrap: true, Card: true}}
		rows = append(rows, menuTCPPlanRows(cfg.lang, plan, false)...)
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Wrap: true, Card: true})
		page := menuMaintenanceConfirmPage(cfg, selected.key, rows)
		return "", menuConfirmPage(ctx, scanner, opts, cfg, page)
	}
	rows = []menuRow{{Text: i18n.T(cfg.lang, stateKey), Tone: tone, Wrap: true, Card: true}}
	rows = append(rows, menuTCPPlanRows(cfg.lang, plan, true)...)
	if blocked {
		rows = append(rows, menuRow{Text: i18n.T(cfg.lang, "menu.tcp.plan.blockedNext"), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	options := []menuResultOption{{Key: "R", LabelKey: "menu.doctor.recheck"}}
	if !blocked && !plan.Noop {
		options = append(options, menuResultOption{Key: "A", LabelKey: "menu.tcp.plan.apply"})
	}
	action := menuShowResult(ctx, scanner, opts, cfg, menuPage{
		Title:      i18n.T(cfg.lang, selected.key),
		Breadcrumb: i18n.T(cfg.lang, "menu.ia.tcp"),
		Summary:    rows,
	}, options, "menu.back")
	return action, action == "A"
}

func menuTCPPlanRows(lang string, plan tcpcfg.Plan, includeImpact bool) []menuRow {
	rows := []menuRow{{Text: i18n.T(lang, "menu.tcp.plan.profile", "BBR + fq"), Tone: menuToneMuted, Wrap: true, Card: true}}
	for _, change := range plan.Keys {
		labelKey := ""
		switch change.Key {
		case menuTCPQDiscKey:
			labelKey = "menu.tcp.key.qdisc"
		case menuTCPCongestionKey:
			labelKey = "menu.tcp.key.congestion"
		default:
			continue
		}
		oldValue := menuTCPValue(lang, map[string]string{"value": change.Old}, "value")
		newValue := menuTCPValue(lang, map[string]string{"value": change.New}, "value")
		rows = append(rows, menuRow{
			Text: i18n.T(lang, "menu.tcp.plan.change", i18n.T(lang, labelKey), oldValue, newValue),
			Tone: menuToneNormal, Wrap: true, Card: true,
		})
	}
	if len(plan.Conflicts) > 0 {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.tcp.plan.conflicts", len(plan.Conflicts)), Tone: menuToneWarning, Wrap: true, Card: true})
	}
	if includeImpact {
		rows = append(rows, menuRow{Text: i18n.T(lang, "menu.tcp.plan.persistence"), Tone: menuToneMuted, Wrap: true, Card: true})
	}
	return rows
}

func menuTCPConfirmedApply(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice, service menuTCPActionService, plan tcpcfg.Plan) {
	_, confirmed := menuTCPPlanPage(ctx, scanner, opts, cfg, selected, plan, true)
	if ctx.Err() != nil {
		return
	}
	if !confirmed {
		menuRenderCancelled(opts, cfg)
		return
	}
	result, err := service.Apply(tcpcfg.ProfileBBRFQ)
	menuTCPShowResult(ctx, scanner, opts, cfg, selected, "apply", result, err)
}

func menuTCPRollbackTask(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice, service menuTCPActionService) {
	rows := []menuRow{
		{Text: i18n.T(cfg.lang, "menu.tcp.rollback.impact"), Tone: menuToneWarning, Wrap: true, Card: true},
		{Text: i18n.T(cfg.lang, "menu.confirm.defaultNo"), Tone: menuToneWarning, Wrap: true, Card: true},
	}
	page := menuMaintenanceConfirmPage(cfg, selected.key, rows)
	if !menuConfirmPage(ctx, scanner, opts, cfg, page) || ctx.Err() != nil {
		if ctx.Err() == nil {
			menuRenderCancelled(opts, cfg)
		}
		return
	}
	result, err := service.Rollback()
	menuTCPShowResult(ctx, scanner, opts, cfg, selected, "rollback", result, err)
}

func menuTCPShowResult(ctx context.Context, scanner *bufio.Scanner, opts Options, cfg config, selected menuChoice, action string, result tcpcfg.Result, err error) {
	stateKey := "menu.tcp.result.unknown"
	tone := menuToneWarning
	switch {
	case err != nil && result.RecoveryUnverified:
		stateKey, tone = "menu.tcp.result.recovery", menuToneError
	case err != nil:
		stateKey = menuTCPMutationErrorKey(err)
		tone = menuToneError
	case action == "rollback" && result.Noop:
		stateKey, tone = "menu.tcp.result.rollbackNone", menuToneMuted
	case action == "rollback" && result.Changed:
		stateKey, tone = "menu.tcp.result.rollbackDone", menuToneSuccess
	case action == "apply" && result.Noop:
		stateKey, tone = "menu.tcp.result.noop", menuToneMuted
	case action == "apply" && result.Changed:
		stateKey, tone = "menu.tcp.result.applied", menuToneSuccess
	case action == "apply" && !result.Changed:
		stateKey, tone = "menu.tcp.result.unchanged", menuToneWarning
	}
	showNext := err == nil || !result.RecoveryUnverified
	menuShowPaginatedResult(ctx, scanner, opts, cfg, func(c config) menuPage {
		rows := []menuRow{{Text: i18n.T(c.lang, stateKey), Tone: tone, Wrap: true, Card: true}}
		if showNext {
			rows = append(rows, menuRow{Text: i18n.T(c.lang, "menu.tcp.result.nextStatus"), Tone: menuToneMuted, Wrap: true, Card: true})
		}
		return menuPage{
			Title:      i18n.T(c.lang, selected.key),
			Breadcrumb: i18n.T(c.lang, "menu.ia.tcp"),
			Summary:    rows,
		}
	}, "menu.back", true)
}

func menuTCPPlanErrorKey(err error) string {
	var classified *store.Error
	if errors.As(err, &classified) {
		switch classified.Kind {
		case store.KindPermission:
			return "menu.tcp.result.permission"
		case store.KindUnsupported:
			return "menu.tcp.result.unsupported"
		}
	}
	return "menu.tcp.plan.unavailable"
}

func menuTCPMutationErrorKey(err error) string {
	var classified *store.Error
	if errors.As(err, &classified) {
		switch classified.Kind {
		case store.KindDrift:
			return "menu.tcp.result.drift"
		case store.KindPermission:
			return "menu.tcp.result.permission"
		case store.KindUnsupported:
			return "menu.tcp.result.unsupported"
		}
	}
	// I/O and verification failures can occur after the journal was written.
	// Never reduce them to "nothing changed" without a core rollback receipt.
	return "menu.tcp.result.recovery"
}
