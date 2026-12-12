package cli

import (
	"fmt"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/release"
)

// renderMaintenanceCategory gives the top-level maintenance page a compact
// state card and separates it visually from the stable task navigation. It is
// deliberately read-only: a remote check happens only after the user selects
// the update-check task.
func renderMaintenanceCategory(opts Options, cfg config) {
	status, err := release.Status(cfg.root)
	state := menuToneWarning
	var summary string
	switch {
	case err != nil:
		summary = i18n.T(cfg.lang, "menu.maintenance.status.unknown")
	case !status.Configured:
		summary = i18n.T(cfg.lang, "menu.maintenance.status.unconfigured")
	case status.CurrentVersion != "":
		summary = fmt.Sprintf(i18n.T(cfg.lang, "menu.maintenance.status.configured"), sanitizeMenuText(status.CurrentVersion))
		state = menuToneNormal
	default:
		summary = i18n.T(cfg.lang, "menu.maintenance.status.ready")
		state = menuToneNormal
	}
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	rows := make([]menuRow, 0, len(menuActions["6"]))
	for i, action := range menuActions["6"] {
		label := i18n.T(cfg.lang, action.key)
		if action.target == "6-updates" {
			// The short group summary distinguishes status, explicit check and
			// confirmed apply without repeating all three long action labels on
			// the maintenance home.
			label = i18n.T(cfg.lang, "menu.maintenance.updatesGroup")
		}
		rows = append(rows, menuRow{Text: fmt.Sprintf("%d  %s", i+1, label), Tone: menuToneAction, Wrap: true})
	}
	page := menuPage{
		Title:          i18n.T(cfg.lang, "menu.category.6"),
		Summary:        []menuRow{{Text: summary, Tone: state, Card: true, Wrap: true}},
		Sections:       []menuSection{{SeparatorBefore: true, Rows: rows}},
		Footer:         menuShortcutRows(cfg.lang, caps, "0", "menu.back"),
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	renderTerminalMenuPage(opts.Out, caps, page)
}
