package cli

import (
	"fmt"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/i18n"
)

// menuIAGroup is a task-oriented destination on a compact category page. Key
// is a letter so the legacy numeric action IDs remain accepted as direct
// shortcuts without assigning two meanings to the same number.
type menuIAGroup struct {
	Key        string
	LabelKey   string
	Target     string
	SummaryKey string
}

type menuIASection struct {
	TitleKey string
	// Actions identify routes in the parent category's complete action list.
	// IDs take precedence; numeric positions are accepted only for the
	// original pre-IA ordering and are validated during initialization.
	Actions []string
}

type menuIADefinition struct {
	Parent     string
	TitleKey   string
	Groups     []menuIAGroup
	Sections   []menuIASection
	AllActions bool
}

// menuLegacyRouteOrder freezes the pre-IA numeric order for the categories
// whose top-level presentation changed. New routes are appended to the
// original list, so old automation keeps its meaning.
var menuLegacyRouteOrder = map[string][]string{
	"3": {"guard-status", "guard-policy", "net-firewall-status", "firewall-apply", "firewall-revert", "tcp-status", "tcp-plan", "tcp-apply", "tcp-rollback", "fail2ban-status", "confirm-system", "balance", "fail2ban-uninstall"},
	"4": {"cert-status", "cert-renew-check", "cert-issue", "schedule-status", "cert-cleanup", "cert-renew-now"},
	"5": {"status", "ops", "doctor", "stats", "logs", "logs-follow", "service-status", "service-start", "service-stop", "service-restart", "rill", "traffic-sample", "speedtest"},
}

var menuIADefinitions = map[string]menuIADefinition{
	"3": {
		TitleKey: "menu.category.3",
		Groups: []menuIAGroup{
			{Key: "G", LabelKey: "menu.ia.guard", SummaryKey: "menu.ia.guardSummary", Target: "3-guard"},
			{Key: "F", LabelKey: "menu.ia.firewall", SummaryKey: "menu.ia.firewallSummary", Target: "3-firewall"},
			{Key: "T", LabelKey: "menu.ia.tcp", SummaryKey: "menu.ia.tcpSummary", Target: "3-tcp"},
			{Key: "B", LabelKey: "menu.ia.balance", SummaryKey: "menu.ia.balanceSummary", Target: "3-balance"},
			{Key: "A", LabelKey: "menu.ia.allTasks", Target: "3-all"},
		},
	},
	"3-guard": {
		Parent: "3", TitleKey: "menu.ia.guard",
		Sections: []menuIASection{{TitleKey: "menu.ia.guardActions", Actions: []string{"guard-status", "guard-policy", "xray-block-status", "xray-block-apply", "xray-block-remove"}}},
	},
	"3-firewall": {
		Parent: "3", TitleKey: "menu.ia.firewall",
		Sections: []menuIASection{{TitleKey: "menu.ia.firewallActions", Actions: []string{"net-firewall-status", "firewall-apply", "firewall-revert", "fail2ban-status", "confirm-system", "fail2ban-uninstall"}}},
	},
	"3-tcp": {
		Parent: "3", TitleKey: "menu.ia.tcp",
		Sections: []menuIASection{{TitleKey: "menu.ia.tcpActions", Actions: []string{"tcp-status", "tcp-plan", "tcp-apply", "tcp-rollback"}}},
	},
	"3-balance": {
		Parent: "3", TitleKey: "menu.ia.balance",
		Sections: []menuIASection{{TitleKey: "menu.ia.balanceActions", Actions: []string{"balance", "balance-add", "balance-remove", "relay-edit"}}},
	},
	"3-all": {Parent: "3", TitleKey: "menu.ia.allTasks", AllActions: true},
	"4": {
		TitleKey: "menu.category.4",
		Groups: []menuIAGroup{
			{Key: "C", LabelKey: "menu.ia.certTasks", SummaryKey: "menu.ia.certSummary", Target: "4-cert"},
			{Key: "A", LabelKey: "menu.ia.automation", SummaryKey: "menu.ia.automationSummary", Target: "4-automation"},
			{Key: "T", LabelKey: "menu.ia.allTasks", Target: "4-all"},
		},
	},
	"4-cert": {
		Parent: "4", TitleKey: "menu.ia.certTasks",
		Sections: []menuIASection{{TitleKey: "menu.ia.certActions", Actions: []string{"cert-status", "cert-renew-check", "cert-issue", "cert-cleanup", "cert-renew-now"}}},
	},
	"4-automation": {
		Parent: "4", TitleKey: "menu.ia.automation",
		Sections: []menuIASection{{TitleKey: "menu.ia.automationActions", Actions: []string{"schedule-status", "cert-schedule-install", "cert-schedule-remove"}}},
	},
	"4-all": {Parent: "4", TitleKey: "menu.ia.allTasks", AllActions: true},
	"5": {
		TitleKey: "menu.category.5",
		Groups: []menuIAGroup{
			{Key: "S", LabelKey: "menu.ia.services", SummaryKey: "menu.ia.servicesSummary", Target: "5-services"},
			{Key: "T", LabelKey: "menu.ia.logsTraffic", SummaryKey: "menu.ia.logsTrafficSummary", Target: "5-logs"},
			{Key: "D", LabelKey: "menu.ia.diagnostics", SummaryKey: "menu.ia.diagnosticsSummary", Target: "5-diagnostics"},
			{Key: "A", LabelKey: "menu.ia.allTasks", Target: "5-all"},
		},
	},
	"5-services": {
		Parent: "5", TitleKey: "menu.ia.services",
		Sections: []menuIASection{{TitleKey: "menu.ia.serviceActions", Actions: []string{"service-status", "service-start", "service-stop", "service-restart", "service-reload", "service-logs"}}},
	},
	"5-logs": {
		Parent: "5", TitleKey: "menu.ia.logsTraffic",
		Sections: []menuIASection{{TitleKey: "menu.ia.logsTrafficActions", Actions: []string{"stats", "logs", "logs-follow", "logs-clean", "traffic-sample", "logs-rotate"}}},
	},
	"5-diagnostics": {
		Parent: "5", TitleKey: "menu.ia.diagnostics",
		Sections: []menuIASection{{TitleKey: "menu.ia.diagnosticsActions", Actions: []string{"status", "ops", "doctor", "rill", "speedtest"}}},
	},
	"5-all": {Parent: "5", TitleKey: "menu.ia.allTasks", AllActions: true},
}

func init() {
	for id, definition := range menuIADefinitions {
		if definition.Parent == "" {
			continue
		}
		parentActions := menuActions[definition.Parent]
		byRoute := map[string]menuChoice{}
		for _, action := range parentActions {
			byRoute[menuRouteID(action)] = action
		}
		refs := []string{}
		for _, section := range definition.Sections {
			refs = append(refs, section.Actions...)
		}
		if definition.AllActions {
			if legacyOrder, ok := menuLegacyRouteOrder[definition.Parent]; ok {
				refs = append(refs, legacyOrder...)
				seen := make(map[string]bool, len(legacyOrder))
				for _, ref := range legacyOrder {
					seen[ref] = true
				}
				for _, action := range parentActions {
					if id := menuRouteID(action); !seen[id] {
						refs = append(refs, id)
					}
				}
			} else {
				for _, action := range parentActions {
					refs = append(refs, menuRouteID(action))
				}
			}
		}
		actions := make([]menuChoice, 0, len(refs))
		for _, ref := range refs {
			action, ok := byRoute[ref]
			if !ok {
				// A missing IA reference is a programming error, never a route
				// to silently drop from the visible menu.
				panic("menu IA " + id + " references unknown route " + ref)
			}
			actions = append(actions, action)
		}
		menuActions[id] = actions
		menuPageParents[id] = definition.Parent
	}
}

func menuRouteID(action menuChoice) string {
	if action.ID != "" {
		return action.ID
	}
	if action.mode != "" {
		return action.mode
	}
	return action.cmd
}

func menuIAHandleChoice(page, choice string) (string, bool) {
	definition, ok := menuIADefinitions[page]
	if !ok || len(definition.Groups) == 0 {
		return page, false
	}
	choice = strings.ToLower(strings.TrimSpace(choice))
	for _, group := range definition.Groups {
		if strings.EqualFold(choice, group.Key) {
			return group.Target, true
		}
	}
	return page, false
}

func menuIABreadcrumb(lang, id string) string {
	definition, ok := menuIADefinitions[id]
	if !ok {
		return ""
	}
	root := definition.Parent
	if root == "" {
		root = id
	}
	rootLabel := i18n.T(lang, "menu.category."+root)
	if definition.Parent == "" {
		return i18n.T(lang, "menu.breadcrumb") + " › " + rootLabel
	}
	return i18n.T(lang, "menu.breadcrumb") + " › " + rootLabel + " › " + i18n.T(lang, definition.TitleKey)
}

// renderMenuIACategory renders compact group pages and their task sections.
// It returns false for pages outside the information-architecture map.
func renderMenuIACategory(opts Options, cfg config, id string, data menuDailyData) bool {
	definition, ok := menuIADefinitions[id]
	if !ok {
		return false
	}
	caps := detectMenuTerminalCaps(opts.In, opts.Out)
	caps.Rows = max(1, caps.Rows-1)
	page := menuPage{
		Breadcrumb:     menuIABreadcrumb(cfg.lang, id),
		Footer:         menuShortcutRows(cfg.lang, caps, "0", "menu.back"),
		OverflowNotice: i18n.T(cfg.lang, "menu.overflow"),
	}
	if len(definition.Groups) > 0 {
		rows := make([]menuRow, 0, len(definition.Groups))
		for _, group := range definition.Groups {
			label := group.Key + "  " + i18n.T(cfg.lang, group.LabelKey)
			rows = append(rows, menuRow{Text: label, Tone: menuToneAction})
			if group.SummaryKey != "" && caps.Columns >= 64 {
				rows = append(rows, menuRow{Text: "   " + i18n.T(cfg.lang, group.SummaryKey), Tone: menuToneMuted, Wrap: true})
			}
		}
		page.Sections = []menuSection{{SeparatorBefore: true, Rows: rows}}
		renderTerminalMenuPage(opts.Out, caps, page)
		return true
	}

	actions := menuActions[id]
	offset := 0
	for _, section := range definition.Sections {
		rows := make([]menuRow, 0, len(section.Actions))
		for range section.Actions {
			if offset >= len(actions) {
				break
			}
			action := actions[offset]
			offset++
			line := fmt.Sprintf("%d  %s", len(rows)+1, i18n.T(cfg.lang, action.key))
			state := menuActionState(data, action)
			tone := menuToneAction
			if !menuActionApplicable(data, action) {
				tone = menuToneMuted
				marker := "[!]"
				if state == menuDataNotApplicable || state == menuDataNotInstalled {
					marker = "N/A"
				}
				line += "  " + marker
			} else if state == menuDataAmbiguous {
				line += "  [?]"
				tone = menuToneWarning
			}
			rows = append(rows, menuRow{Text: line, Tone: tone})
		}
		if len(rows) > 0 {
			page.Sections = append(page.Sections, menuSection{SeparatorBefore: true, Rows: rows})
		}
	}
	if definition.AllActions {
		rows := make([]menuRow, 0, len(actions))
		for i, action := range actions {
			line := fmt.Sprintf("%d  %s", i+1, i18n.T(cfg.lang, action.key))
			tone := menuToneAction
			if !menuActionApplicable(data, action) {
				tone = menuToneMuted
				line += "  [!]"
			}
			rows = append(rows, menuRow{Text: line, Tone: tone})
		}
		page.Sections = []menuSection{{SeparatorBefore: true, Rows: rows}}
	}
	renderTerminalMenuPage(opts.Out, caps, page)
	return true
}

// menuIALegacyChoice allows the category page's historical numeric shortcuts
// while its visible top-level navigation uses task groups.
func menuIALegacyChoice(page, choice string) (menuChoice, bool) {
	order, ok := menuLegacyRouteOrder[page]
	if !ok {
		return menuChoice{}, false
	}
	n, err := menuAtoi(choice)
	if err != nil || n < 1 || n > len(order) {
		return menuChoice{}, false
	}
	wanted := order[n-1]
	for _, action := range menuActions[page] {
		if menuRouteID(action) == wanted {
			return action, true
		}
	}
	panic("legacy menu order references unknown route " + wanted)
}
