package cli

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/app"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/host"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/legacybridge"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/runtime"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/store"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

// menuDataState distinguishes facts from missing or inapplicable data. A zero
// value must never be rendered as a healthy/available state.
type menuDataState string

const (
	menuDataKnown         menuDataState = "known"
	menuDataUnknown       menuDataState = "unknown"
	menuDataNotApplicable menuDataState = "not-applicable"
	menuDataNotInstalled  menuDataState = "not-installed"
	menuDataError         menuDataState = "error"
	menuDataAmbiguous     menuDataState = "ambiguous"
)

// menuDataValue couples a field to its evidence state. ReasonCode is a stable,
// non-sensitive identifier suitable for localized UI copy; it is not a raw
// filesystem or service-manager error.
type menuDataValue[T any] struct {
	State      menuDataState
	Value      T
	ReasonCode string
}

type menuDailyUser struct {
	// Index is scoped to this read snapshot and must be re-resolved before any
	// mutation. It is never a durable identifier.
	Index       int
	DisplayName string
	Primary     bool
}

type menuDailyInbound struct {
	Index     int
	Tag       string
	Protocol  string
	Network   string
	Security  string
	Port      string
	UserCount menuDataValue[int]
	Users     menuDataValue[[]menuDailyUser]
}

type menuDailyTask struct {
	// ID is stable UI identity, not a command string.
	ID    string
	State menuDataState
	// CandidateCount is meaningful only when State is known or ambiguous.
	CandidateCount int
	ReasonCode     string
}

// menuLegacyInfo is the read-only result of the legacy audit. It carries only
// non-sensitive classification fields; the full audit stays in `bridge audit`.
type menuLegacyInfo struct {
	Version string
	Role    string
	TLS     string
}

type menuDailyData struct {
	Installation menuDataValue[bool]
	Legacy       menuDataValue[menuLegacyInfo]
	Role         menuDataValue[string]
	XrayService  menuDataValue[string]
	NginxService menuDataValue[string]
	PublicPort   menuDataValue[string]
	Inbounds     menuDataValue[[]menuDailyInbound]
	Tasks        []menuDailyTask
}

// menuDailyTaskIDs are the read-only facts and common daily actions this
// adapter can safely describe. The actual interaction and invocation contract
// is owned by the route integrator. All writes must still go through existing
// CLI dispatchers and core transactions.
const (
	menuTaskNodeOverview = "node.overview"
	menuTaskShare        = "node.share"
	menuTaskPublicPort   = "node.public-port"
	menuTaskUsersList    = "users.list"
	menuTaskUsersAdd     = "users.add"
	menuTaskUsersRemove  = "users.remove"
	menuTaskUsersUUID    = "users.uuid"
)

// readMenuDailyData gathers one bounded, read-only snapshot for menu routing.
// It uses app.Status/Inspect and the existing Xray config parser; it performs
// no service commands, network calls, writes, or CLI mutations. Inbounds and
// user indices are snapshot-local. Callers must refresh and re-resolve them
// immediately before any write. UUIDs, flows, shortIds, and credential values
// are intentionally excluded. Email is used only as a display label when
// configured; absent labels become a localized-by-caller ordinal fallback.
//
// Integration contract:
//   - render only fields whose State is Known; unknown/error are not healthy;
//   - hide or disable NotApplicable tasks with an explanation;
//   - require explicit object selection when a task is Ambiguous;
//   - treat this snapshot as advisory, never as authorization or write input;
//   - build command args for existing dispatch/core paths, not business logic.
func readMenuDailyData(ctx context.Context, root, lang string) menuDailyData {
	data := emptyMenuDailyData()
	paths, err := host.NewPaths(root)
	if err != nil {
		data.Installation = menuDataValue[bool]{State: menuDataError, ReasonCode: "root-unavailable"}
		markTasks(&data, menuDataError, "root-unavailable")
		return data
	}
	metadata, _, metadataErr := store.LoadMetadata(paths)
	if metadataErr != nil {
		var stateErr *store.Error
		if errors.As(metadataErr, &stateErr) && stateErr.Kind == store.KindNotFound {
			if legacy, ok := readLegacyInfo(root); ok {
				data.Legacy = menuDataValue[menuLegacyInfo]{State: menuDataKnown, Value: legacy}
			}
			markNotInstalled(&data)
			return data
		}
		data.Installation = menuDataValue[bool]{State: menuDataError, ReasonCode: "metadata-unavailable"}
		data.Inbounds = menuDataValue[[]menuDailyInbound]{State: menuDataError, ReasonCode: "metadata-unavailable"}
		markTasks(&data, menuDataError, "metadata-unavailable")
		return data
	}
	if metadata.Role == "relay" {
		// A relay intentionally has no local Xray config. App.Status currently
		// resolves a fallback runtime path before checking runtimeSha256, so load
		// the validated ownership metadata first and take the relay N/A branch
		// without treating that absent Xray file as an installation failure.
		data.Installation = menuDataValue[bool]{State: menuDataKnown, Value: true}
		data.Role = menuDataValue[string]{State: menuDataKnown, Value: metadata.Role}
		data.XrayService = menuDataValue[string]{State: menuDataNotApplicable, ReasonCode: "relay-has-no-local-xray"}
		if ownsManagedNginx(metadata) {
			services := runtime.InspectServices(ctx, paths.Root)
			data.NginxService = serviceMenuValue(services.Nginx)
		} else {
			data.NginxService = menuDataValue[string]{State: menuDataNotApplicable, ReasonCode: "nginx-not-managed"}
		}
		data.PublicPort = menuDataValue[string]{State: menuDataUnknown, ReasonCode: "relay-port-not-in-status"}
		data.Inbounds = menuDataValue[[]menuDailyInbound]{State: menuDataNotApplicable, ReasonCode: "relay-has-no-local-xray"}
		markRelayTasks(&data)
		return data
	}

	appView := &app.App{Paths: paths, Lang: lang}
	status, statusErr := appView.Status(ctx)
	if statusErr != nil {
		var stateErr *store.Error
		if errors.As(statusErr, &stateErr) && stateErr.Kind == store.KindNotFound {
			markNotInstalled(&data)
			return data
		}
		data.Installation = menuDataValue[bool]{State: menuDataError, ReasonCode: "status-unavailable"}
		if status.Installed {
			data.Installation.Value = true
		}
		if status.Role != "" {
			data.Role = menuDataValue[string]{State: menuDataKnown, Value: status.Role}
		}
		data.XrayService = serviceMenuValue(status.Service.Xray)
		data.NginxService = serviceMenuValue(status.Service.Nginx)
		data.Inbounds = menuDataValue[[]menuDailyInbound]{State: menuDataError, ReasonCode: "runtime-inspection-failed"}
		markTasks(&data, menuDataError, "status-unavailable")
		return data
	}
	if !status.Installed {
		markNotInstalled(&data)
		return data
	}
	data.Installation = menuDataValue[bool]{State: menuDataKnown, Value: true}
	data.Role = menuDataValue[string]{State: menuDataKnown, Value: status.Role}

	data.XrayService = serviceMenuValue(status.Service.Xray)
	if ownsManagedNginx(metadata) {
		data.NginxService = serviceMenuValue(status.Service.Nginx)
	} else {
		data.NginxService = menuDataValue[string]{State: menuDataNotApplicable, ReasonCode: "nginx-not-managed"}
	}
	if metadata.Install != nil && metadata.Install.Port >= 1 && metadata.Install.Port <= 65535 {
		data.PublicPort = menuDataValue[string]{State: menuDataKnown, Value: strconv.Itoa(metadata.Install.Port)}
	} else {
		data.PublicPort = menuDataValue[string]{State: menuDataUnknown, ReasonCode: "public-port-not-recorded"}
	}

	view, inspectErr := appView.Inspect("")
	if inspectErr != nil {
		data.Inbounds = menuDataValue[[]menuDailyInbound]{State: menuDataError, ReasonCode: "runtime-inspection-failed"}
		markNodeTasks(&data, 0, "runtime-inspection-failed")
		return data
	}
	if !status.Config.MatchesMetadata {
		// The file is parseable, but actions that mutate or publish links must
		// not silently consume a config that diverges from its ownership record.
		data.PublicPort = menuDataValue[string]{State: menuDataUnknown, ReasonCode: "runtime-metadata-drift"}
		data.Inbounds = menuDataValue[[]menuDailyInbound]{State: menuDataUnknown, ReasonCode: "runtime-metadata-drift"}
		markNodeTasks(&data, 0, "runtime-metadata-drift")
		return data
	}
	runtimePath, pathErr := store.ResolveRuntimePath(paths, "")
	if pathErr != nil {
		data.Inbounds = menuDataValue[[]menuDailyInbound]{State: menuDataError, ReasonCode: "runtime-config-unavailable"}
		markNodeTasks(&data, 0, "runtime-config-unavailable")
		return data
	}
	raw, _, readErr := store.ReadRegular(runtimePath, "runtime config")
	if readErr != nil {
		data.Inbounds = menuDataValue[[]menuDailyInbound]{State: menuDataError, ReasonCode: "runtime-config-unavailable"}
		markNodeTasks(&data, 0, "runtime-config-unavailable")
		return data
	}

	inbounds := make([]menuDailyInbound, 0, len(view.Inbounds))
	vlessCount := 0
	userParseFailed := false
	for _, inbound := range view.Inbounds {
		item := menuDailyInbound{
			Index: inbound.Index, Tag: stripTerminalControls(inbound.Tag),
			Protocol: stripTerminalControls(inbound.Protocol), Network: stripTerminalControls(inbound.Network),
			Security: stripTerminalControls(inbound.Security), Port: stripTerminalControls(inbound.Port),
		}
		if strings.EqualFold(inbound.Protocol, "vless") {
			vlessCount++
			users, usersErr := xraycfg.ListUsers(raw, inbound.Index)
			if usersErr != nil {
				item.Users = menuDataValue[[]menuDailyUser]{State: menuDataError, ReasonCode: "user-list-unavailable"}
				item.UserCount = menuDataValue[int]{State: menuDataError, ReasonCode: "user-list-unavailable"}
				userParseFailed = true
			} else {
				displayUsers := make([]menuDailyUser, 0, len(users))
				for _, user := range users {
					name := strings.TrimSpace(stripTerminalControls(user.Email))
					if name == "" {
						name = "User " + strconv.Itoa(user.Index+1)
					}
					displayUsers = append(displayUsers, menuDailyUser{Index: user.Index, DisplayName: name, Primary: user.Primary})
				}
				item.Users = menuDataValue[[]menuDailyUser]{State: menuDataKnown, Value: displayUsers}
				item.UserCount = menuDataValue[int]{State: menuDataKnown, Value: len(displayUsers)}
			}
		} else {
			item.Users = menuDataValue[[]menuDailyUser]{State: menuDataNotApplicable, ReasonCode: "inbound-does-not-support-vless-users"}
			item.UserCount = menuDataValue[int]{State: menuDataNotApplicable, ReasonCode: "inbound-does-not-support-vless-users"}
		}
		inbounds = append(inbounds, item)
	}
	data.Inbounds = menuDataValue[[]menuDailyInbound]{State: menuDataKnown, Value: inbounds}
	markNodeTasks(&data, vlessCount, "")
	if userParseFailed {
		for i := range data.Tasks {
			if data.Tasks[i].ID == menuTaskUsersList || data.Tasks[i].ID == menuTaskUsersAdd || data.Tasks[i].ID == menuTaskUsersRemove || data.Tasks[i].ID == menuTaskUsersUUID {
				data.Tasks[i].State = menuDataError
				data.Tasks[i].ReasonCode = "user-list-unavailable"
			}
		}
	}
	return data
}

func emptyMenuDailyData() menuDailyData {
	return menuDailyData{
		Installation: menuDataValue[bool]{State: menuDataUnknown, ReasonCode: "not-inspected"},
		Legacy:       menuDataValue[menuLegacyInfo]{State: menuDataUnknown, ReasonCode: "not-inspected"},
		Role:         menuDataValue[string]{State: menuDataUnknown, ReasonCode: "not-inspected"},
		XrayService:  menuDataValue[string]{State: menuDataUnknown, ReasonCode: "not-inspected"},
		NginxService: menuDataValue[string]{State: menuDataUnknown, ReasonCode: "not-inspected"},
		PublicPort:   menuDataValue[string]{State: menuDataUnknown, ReasonCode: "not-inspected"},
		Inbounds:     menuDataValue[[]menuDailyInbound]{State: menuDataUnknown, ReasonCode: "not-inspected"},
	}
}

func markNotInstalled(data *menuDailyData) {
	data.Installation = menuDataValue[bool]{State: menuDataNotInstalled, Value: false, ReasonCode: "manager-not-installed"}
	data.Role = menuDataValue[string]{State: menuDataNotApplicable, ReasonCode: "manager-not-installed"}
	data.XrayService = menuDataValue[string]{State: menuDataNotApplicable, ReasonCode: "manager-not-installed"}
	data.NginxService = menuDataValue[string]{State: menuDataNotApplicable, ReasonCode: "manager-not-installed"}
	data.PublicPort = menuDataValue[string]{State: menuDataNotApplicable, ReasonCode: "manager-not-installed"}
	data.Inbounds = menuDataValue[[]menuDailyInbound]{State: menuDataNotApplicable, ReasonCode: "manager-not-installed"}
	markTasks(data, menuDataNotInstalled, "manager-not-installed")
}

func markRelayTasks(data *menuDailyData) {
	data.Tasks = []menuDailyTask{
		{ID: menuTaskNodeOverview, State: menuDataKnown},
		{ID: menuTaskShare, State: menuDataNotApplicable, ReasonCode: "relay-has-no-local-xray"},
		{ID: menuTaskPublicPort, State: menuDataUnknown, ReasonCode: "relay-port-not-in-status"},
		{ID: menuTaskUsersList, State: menuDataNotApplicable, ReasonCode: "relay-has-no-local-xray"},
		{ID: menuTaskUsersAdd, State: menuDataNotApplicable, ReasonCode: "relay-has-no-local-xray"},
		{ID: menuTaskUsersRemove, State: menuDataNotApplicable, ReasonCode: "relay-has-no-local-xray"},
		{ID: menuTaskUsersUUID, State: menuDataNotApplicable, ReasonCode: "relay-has-no-local-xray"},
	}
}

func markNodeTasks(data *menuDailyData, vlessCount int, reason string) {
	state := menuDataKnown
	if reason != "" {
		state = menuDataError
	}
	data.Tasks = []menuDailyTask{
		{ID: menuTaskNodeOverview, State: state, ReasonCode: reason},
		{ID: menuTaskShare, State: taskSelectionState(state, vlessCount), CandidateCount: vlessCount, ReasonCode: taskReason(state, vlessCount, reason)},
		{ID: menuTaskPublicPort, State: data.PublicPort.State, ReasonCode: data.PublicPort.ReasonCode},
		{ID: menuTaskUsersList, State: taskSelectionState(state, vlessCount), CandidateCount: vlessCount, ReasonCode: taskReason(state, vlessCount, reason)},
		{ID: menuTaskUsersAdd, State: taskSelectionState(state, vlessCount), CandidateCount: vlessCount, ReasonCode: taskReason(state, vlessCount, reason)},
		{ID: menuTaskUsersRemove, State: taskSelectionState(state, vlessCount), CandidateCount: vlessCount, ReasonCode: taskReason(state, vlessCount, reason)},
		{ID: menuTaskUsersUUID, State: taskSelectionState(state, vlessCount), CandidateCount: vlessCount, ReasonCode: taskReason(state, vlessCount, reason)},
	}
}

func taskSelectionState(parent menuDataState, candidates int) menuDataState {
	if parent != menuDataKnown {
		return parent
	}
	if candidates == 0 {
		return menuDataNotApplicable
	}
	if candidates > 1 {
		return menuDataAmbiguous
	}
	return menuDataKnown
}

func taskReason(parent menuDataState, candidates int, reason string) string {
	if reason != "" {
		return reason
	}
	if candidates == 0 {
		return "no-vless-inbound"
	}
	if candidates > 1 {
		return "inbound-selection-required"
	}
	return ""
}

func markTasks(data *menuDailyData, state menuDataState, reason string) {
	data.Tasks = []menuDailyTask{
		{ID: menuTaskNodeOverview, State: state, ReasonCode: reason},
		{ID: menuTaskShare, State: state, ReasonCode: reason},
		{ID: menuTaskPublicPort, State: state, ReasonCode: reason},
		{ID: menuTaskUsersList, State: state, ReasonCode: reason},
		{ID: menuTaskUsersAdd, State: state, ReasonCode: reason},
		{ID: menuTaskUsersRemove, State: state, ReasonCode: reason},
		{ID: menuTaskUsersUUID, State: state, ReasonCode: reason},
	}
}

// readLegacyInfo performs the bounded, read-only legacy audit used only when no
// Go metadata exists. A fresh root yields no legacy evidence and stays on the
// not-installed page; only a readable legacy script/entry/metadata counts.
func readLegacyInfo(root string) (menuLegacyInfo, bool) {
	audit, err := legacybridge.AuditMigration(root)
	if err != nil {
		return menuLegacyInfo{}, false
	}
	if audit.LegacyVersion == "" && !audit.Entry.Exists && audit.LegacyScript.SHA256 == "" {
		return menuLegacyInfo{}, false
	}
	return menuLegacyInfo{Version: audit.LegacyVersion, Role: audit.Role, TLS: audit.TLS}, true
}

func ownsManagedNginx(metadata store.Metadata) bool {
	for _, resource := range metadata.OwnedResources {
		rel := filepath.ToSlash(filepath.Clean(resource))
		if strings.HasPrefix(rel, "etc/idleleo/conf/nginx/") || strings.HasPrefix(rel, "usr/local/nginx/") {
			return true
		}
	}
	return false
}

func serviceMenuValue(value string) menuDataValue[string] {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "active", "inactive", "failed", "activating", "deactivating", "maintenance":
		return menuDataValue[string]{State: menuDataKnown, Value: strings.ToLower(strings.TrimSpace(value))}
	case "":
		return menuDataValue[string]{State: menuDataUnknown, ReasonCode: "service-state-not-recorded"}
	default:
		return menuDataValue[string]{State: menuDataUnknown, ReasonCode: "service-state-unavailable"}
	}
}
