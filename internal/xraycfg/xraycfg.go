// Package xraycfg generates new-install Xray configurations, edits users in an
// existing configuration and renders client share information.
//
// It never writes files itself: callers either validate the candidate with a
// real `xray -test` (generation) or route the edit through internal/change so
// the atomic transaction, rollback and lock still apply.
package xraycfg

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/compat"
)

// Modes mirror the Bash install modes that this package can build.
const (
	ModeReality        = "reality"
	ModeRealityNginx   = "reality-nginx"
	ModeRealityBalance = "reality-balance"
	ModeTLS            = "tls"
	// ModeTLSDirect marks a config whose inbounds terminate TLS without a
	// managed Nginx front. It is an edit-time classification only and is never
	// written to install metadata or passed to Generate.
	ModeTLSDirect = "tls-direct"
	ModeNone      = "none"
)

// Reality balance roles mirror the Bash primary/secondary wizard profiles.
const (
	BalanceRolePrimary   = "primary"
	BalanceRoleSecondary = "secondary"
)

// realityBalanceBackendPort is the fixed loopback port the Bash Reality
// template keeps for a balance primary; the primary Nginx front owns the
// public port.
const realityBalanceBackendPort = 9443

// Transports are the backend transports used with Nginx TLS or no TLS.
const (
	TransportWS    = "ws"
	TransportGRPC  = "grpc"
	TransportXHTTP = "xhttp"
	TransportRaw   = "raw"
	// TransportWSXHTTP is the Bash two-entry combination: a ws primary plus an
	// xhttp inbound on its own port.
	TransportWSXHTTP = "ws+xhttp"
	// TransportMulti is the Bash multi-entry topology: one base inbound plus
	// the two remaining transports on their own loopback ports.
	TransportMulti = "ws+grpc+xhttp"
)

// inboundDef is one generated inbound entry.
type inboundDef struct {
	tag         string
	transport   string
	port        int
	listen      string
	email       string
	flow        string
	path        string
	serviceName string
}

// Spec describes one to-be-generated configuration.
type Spec struct {
	Mode         string
	Transport    string
	Port         int
	PublicPort   int
	RedirectPort int
	Listen       string
	Domain       string
	CertFile     string
	KeyFile      string
	Target       string
	ServerNames  []string
	Path         string
	ServiceName  string
	UUID         string
	// UUID5 is the Bash-style mapping string (max 30 chars) used to derive a
	// stable RFC 4122 v5 UUID in the all-zero namespace when UUID is omitted.
	UUID5      string
	Email      string
	Flow       string
	PrivateKey string
	ShortID    string
	// ShortIDs is the explicit Reality accepted-sid list. A nil slice keeps the
	// install behaviour (ShortID or a generated id); a non-nil empty slice
	// deliberately emits "shortIds": [] and must only come from an edit.
	ShortIDs []string
	// LinkFingerprint/LinkSpiderX shape the share link and Clash proxy only.
	// They never appear in the runtime config; the server keeps working with any
	// client-side fingerprint or spiderX.
	LinkFingerprint  string
	LinkSpiderX      string
	AllowNonLoopback bool
	// BalanceRole is required by ModeRealityBalance: primary runs the Nginx
	// stream front, secondary only serves the Reality backend.
	BalanceRole string
	// Backends are extra host:port entries written into the primary
	// Nginx upstream fragment. Empty means the local 127.0.0.1:9443 backend.
	Backends []string
	// UnknownSNIPolicy selects the Bash SNI guard branch: isolate (default),
	// reject. decoy requires pre-existing site artifacts and is refused here.
	UnknownSNIPolicy string
	// ExtraTransports appends additional transport inbounds after the primary
	// one without replacing it (used by TLS/None `config edit --add-transport`).
	ExtraTransports []string
	// WSPort/GRPCPort/XHTTPPort pin the automatically added transport inbound
	// ports (Bash asks the same question as "custom ws/gRPC/xHTTP port").
	// Zero selects a deterministic free port from the Bash pool.
	WSPort    int
	GRPCPort  int
	XHTTPPort int
	// SkipPortProbe disables the pre-flight bind check for config adoption.
	SkipPortProbe bool
	// FrontNginx describes the installed front Nginx build's capabilities. A
	// zero value means "no front was probed" and renders the Bash-parity
	// default profile (split `http2 on;` + QUIC listeners). A probed older
	// build reports HTTP2Directive/HTTP3 false and gets the legacy
	// `listen ... ssl http2;` form without QUIC.
	FrontNginx NginxCapabilities
	// PreservedPorts lists listener ports owned by the live config being
	// edited. The service restart releases them before the new config starts,
	// so the picker skips their bind probe; duplicate assignments are still
	// rejected through used. A genuinely new primary/public port is checked
	// separately by EditRuntime and is not in this set.
	PreservedPorts map[int]bool
	// RoutingBlock is the traffic-block state that must survive regeneration.
	// Nil means this install never applied blocking, so the edit keeps the old
	// behaviour of refusing any routing change.
	RoutingBlock *BlockState
	// extraXHTTPPath is the generated default for the added xhttp inbound in
	// ws+xhttp/multi topologies (Bash uses a separate random path per transport).
	extraXHTTPPath string
}

// extraPort returns the operator-pinned port for an added transport, or zero
// when the generator should pick one.
func (s Spec) extraPort(transport string) int {
	switch transport {
	case TransportWS:
		return s.WSPort
	case TransportGRPC:
		return s.GRPCPort
	case TransportXHTTP:
		return s.XHTTPPort
	default:
		return 0
	}
}

// extraListenFor mirrors the Bash listen address for added transports. Bash
// rewrites every ws/gRPC/xHTTP tag to the resolved listen address for the
// no-TLS branch, so an explicitly allowed non-loopback address must apply to
// the added inbounds as well. TLS stays on loopback because Nginx fronts it.
func extraListenFor(spec Spec) string {
	if spec.Mode == ModeReality || spec.Mode == ModeRealityNginx || spec.Mode == ModeNone {
		return spec.Listen
	}
	return "127.0.0.1"
}

// UserView is one VLESS client in the generated/edited inbound.
type UserView struct {
	Index   int    `json:"index"`
	UUID    string `json:"uuid"`
	Email   string `json:"email,omitempty"`
	Flow    string `json:"flow,omitempty"`
	Level   int    `json:"level"`
	Primary bool   `json:"primary"`
}

// Generated is the in-memory result of a new-install generation.
type Generated struct {
	Mode       string     `json:"mode"`
	Transport  string     `json:"transport"`
	Port       int        `json:"port"`
	PublicPort int        `json:"publicPort"`
	Listen     string     `json:"listen"`
	Config     []byte     `json:"-"`
	Users      []UserView `json:"users"`
	UUID       string     `json:"uuid"`
	IDC        string     `json:"idc,omitempty"`
	SpiderX    string     `json:"spiderX,omitempty"`
	ShortID    string     `json:"shortId,omitempty"`
	ShortIDs   []string   `json:"shortIds,omitempty"`
	PrivateKey string     `json:"privateKey"`
	PublicKey  string     `json:"publicKey"`
	ServerName string     `json:"serverName,omitempty"`
	Target     string     `json:"target,omitempty"`
	ShareURI   string     `json:"shareUri"`
	ClashYAML  string     `json:"clashYaml,omitempty"`
	NginxConf  string     `json:"nginxConf,omitempty"`
	// NginxFragments holds the files the Bash installer writes next to the
	// stream config (upstream servers, SNI map entries, isolate site).
	NginxFragments map[string]string `json:"nginxFragments,omitempty"`
	BalanceRole    string            `json:"balanceRole,omitempty"`
	Warnings       []string          `json:"warnings"`
}

const (
	defaultPath        = "/ray/"
	defaultGRPCService = "idleleo-grpc"
	defaultEmail       = "me@hey.run"
	defaultRealityFlow = "xtls-rprx-vision"

	// DefaultCertFile/DefaultKeyFile are the pair Bash installs for every TLS
	// site. They are exported because an in-place edit has to keep comparing
	// against the same default the generator applies.
	DefaultCertFile = "/etc/idleleo/cert/xray.crt"
	DefaultKeyFile  = "/etc/idleleo/cert/xray.key"
)

// Generate builds one configuration and its client artifacts. Secrets are
// created with crypto/rand when the spec does not supply them.
func Generate(spec Spec) (Generated, error) {
	spec.Mode = strings.ToLower(strings.TrimSpace(spec.Mode))
	if spec.Mode == "" {
		spec.Mode = ModeReality
	}
	g := Generated{Mode: spec.Mode, Warnings: []string{}}
	if spec.Mode == ModeRealityBalance {
		// Bash exposes the role as an explicit wizard choice; requiring it here
		// avoids silently deploying a front-end on a server meant as a backend.
		spec.BalanceRole = strings.ToLower(strings.TrimSpace(spec.BalanceRole))
		switch spec.BalanceRole {
		case BalanceRolePrimary, BalanceRoleSecondary:
		default:
			return Generated{}, fmt.Errorf("reality-balance requires --role primary or secondary")
		}
		g.BalanceRole = spec.BalanceRole
	}
	switch spec.Mode {
	case ModeReality, ModeRealityNginx, ModeRealityBalance:
		spec.Transport = strings.ToLower(strings.TrimSpace(spec.Transport))
		switch spec.Transport {
		case "", TransportRaw:
			spec.Transport = TransportRaw
		case TransportWSXHTTP:
			if spec.Mode == ModeRealityBalance {
				return Generated{}, fmt.Errorf("reality-balance does not support transport %q", spec.Transport)
			}
		case TransportMulti, TransportWS, TransportGRPC, TransportXHTTP:
			// Reality stays the primary raw inbound; the requested transport is
			// added alongside it, matching Bash reality_add_more (which also
			// keeps Reality as the primary entry for single and multi additions).
			if spec.Mode == ModeRealityBalance {
				return Generated{}, fmt.Errorf("reality-balance does not support transport %q", spec.Transport)
			}
		default:
			return Generated{}, fmt.Errorf("unsupported transport %q for mode %s", spec.Transport, spec.Mode)
		}
		g.Transport = spec.Transport
	case ModeTLS, ModeNone:
		if spec.Transport == "" {
			spec.Transport = TransportWS
		}
		spec.Transport = strings.ToLower(spec.Transport)
		switch spec.Transport {
		case TransportWS, TransportGRPC, TransportXHTTP, TransportWSXHTTP, TransportMulti:
		default:
			return Generated{}, fmt.Errorf("unsupported transport %q for mode %s", spec.Transport, spec.Mode)
		}
		seenExtra := map[string]bool{spec.Transport: true}
		for i, extra := range spec.ExtraTransports {
			extra = strings.ToLower(strings.TrimSpace(extra))
			switch extra {
			case TransportWS, TransportGRPC, TransportXHTTP:
			default:
				return Generated{}, fmt.Errorf("unsupported added transport %q for mode %s", extra, spec.Mode)
			}
			if seenExtra[extra] {
				return Generated{}, fmt.Errorf("transport %q is already configured", extra)
			}
			seenExtra[extra] = true
			spec.ExtraTransports[i] = extra
		}
		g.Transport = spec.Transport
	default:
		return Generated{}, fmt.Errorf("unsupported mode %q", spec.Mode)
	}
	if spec.Port == 0 {
		switch spec.Mode {
		case ModeReality, ModeRealityNginx, ModeRealityBalance:
			spec.Port = 443
		default:
			spec.Port = 10086
		}
	}
	if spec.Port < 1 || spec.Port > 65535 {
		return Generated{}, fmt.Errorf("port must be between 1 and 65535")
	}
	// Bash reserves 9403/9404/9443/9444 for the SNI guard and Reality backend
	// and rejects them as the operator-facing port for every Reality mode.
	if spec.Mode == ModeReality || spec.Mode == ModeRealityNginx || spec.Mode == ModeRealityBalance {
		if isRealityReservedPort(spec.Port) {
			return Generated{}, &RealityReservedPortError{Port: spec.Port}
		}
	}
	if spec.RedirectPort == 0 {
		spec.RedirectPort = 80
	}
	if spec.RedirectPort < 1 || spec.RedirectPort > 65535 {
		return Generated{}, fmt.Errorf("redirect port must be between 1 and 65535")
	}
	if spec.PublicPort == 0 {
		switch spec.Mode {
		case ModeTLS:
			spec.PublicPort = 443
		case ModeRealityNginx, ModeRealityBalance:
			// Bash treats the selected port as the Nginx front port; Xray keeps
			// listening on the fixed loopback backend port.
			spec.PublicPort = spec.Port
		default:
			spec.PublicPort = spec.Port
		}
	}
	if spec.Mode == ModeTLS && spec.RedirectPort == spec.PublicPort {
		return Generated{}, fmt.Errorf("redirect port %d conflicts with the TLS public port", spec.RedirectPort)
	}
	if spec.Mode == ModeNone && spec.RedirectPort != 0 && spec.RedirectPort == spec.Port {
		return Generated{}, fmt.Errorf("redirect port %d conflicts with the none mode main port", spec.RedirectPort)
	}
	if spec.PublicPort < 1 || spec.PublicPort > 65535 {
		return Generated{}, fmt.Errorf("public port must be between 1 and 65535")
	}
	// The Nginx front owns the public port, so it must not collide with a
	// loopback port Xray or the SNI guard keeps bound. Bash has no separate
	// public port, but its operator port goes through the same reserved check.
	if (spec.Mode == ModeRealityNginx ||
		(spec.Mode == ModeRealityBalance && spec.BalanceRole == BalanceRolePrimary)) &&
		isRealityReservedPort(spec.PublicPort) {
		return Generated{}, &RealityReservedPortError{Port: spec.PublicPort, Public: true}
	}
	envListen := false
	var listenWarnings []string
	if spec.Listen == "" {
		if spec.Mode == ModeReality || spec.Mode == ModeRealityBalance {
			spec.Listen = "0.0.0.0"
		} else {
			spec.Listen = "127.0.0.1"
			// Bash resolves WS_BACKEND_LISTEN_ADDR for new unencrypted
			// ws/gRPC/xHTTP deployments (TLS mode keeps loopback). An invalid
			// value falls back to 127.0.0.1 with a warning.
			if spec.Mode == ModeNone {
				if raw := strings.TrimSpace(os.Getenv("WS_BACKEND_LISTEN_ADDR")); raw != "" {
					if err := validateListenAddress(raw); err == nil {
						spec.Listen = raw
						envListen = true
					} else {
						listenWarnings = append(listenWarnings, "invalid WS_BACKEND_LISTEN_ADDR "+raw+", falling back to 127.0.0.1")
					}
				}
			}
		}
	}
	for _, w := range listenWarnings {
		g.Warnings = append(g.Warnings, w)
	}
	if err := validateListenAddress(spec.Listen); err != nil {
		return Generated{}, err
	}
	if spec.Mode == ModeNone && !isLoopback(spec.Listen) && !spec.AllowNonLoopback && !envListen {
		return Generated{}, fmt.Errorf("non-loopback listen %q requires explicit confirmation", spec.Listen)
	}
	if spec.Email == "" {
		spec.Email = defaultEmail
	}
	if spec.UUID5 != "" {
		if len([]rune(spec.UUID5)) > 30 {
			return Generated{}, fmt.Errorf("UUIDv5 mapping string must be at most 30 characters")
		}
		derived := UUIDv5Default(spec.UUID5)
		if spec.UUID != "" && !strings.EqualFold(spec.UUID, derived) {
			return Generated{}, fmt.Errorf("--uuid %s does not match UUIDv5(%q)=%s", spec.UUID, spec.UUID5, derived)
		}
		spec.UUID = derived
	} else if spec.UUID == "" {
		idc, err := NewIDC()
		if err != nil {
			return Generated{}, err
		}
		spec.UUID5 = idc
		spec.UUID = UUIDv5Default(idc)
	}
	if !validUUID(spec.UUID) {
		return Generated{}, fmt.Errorf("uuid is not a valid RFC4122 value")
	}
	pathAuto := spec.Path == ""
	if spec.Path == "" {
		// Bash asks for a custom disguise path and otherwise generates a random
		// 4-15 hex segment (md5 of urandom, random_num). A fixed /ray/ default is a
		// fingerprint and was flagged in the audit (I13).
		segment, err := newRandomPathSegment()
		if err != nil {
			return Generated{}, err
		}
		if spec.Transport == TransportRaw {
			spec.Path = "/ray/"
		} else if spec.Transport == TransportXHTTP {
			spec.Path = "/" + segment
		} else {
			spec.Path = "/" + segment + "/"
		}
	}
	spec.extraXHTTPPath = defaultXHTTPPath
	if spec.Transport == TransportWSXHTTP || spec.Transport == TransportMulti {
		if pathAuto {
			segment, err := newRandomPathSegment()
			if err != nil {
				return Generated{}, err
			}
			spec.extraXHTTPPath = "/" + segment + "/"
		} else {
			spec.extraXHTTPPath = defaultXHTTPPath
		}
	}
	if !strings.HasPrefix(spec.Path, "/") {
		spec.Path = "/" + spec.Path
	}
	if spec.Transport == TransportXHTTP || spec.Transport == TransportWSXHTTP || spec.Transport == TransportMulti {
		// Install, generate, edit and share-link import all converge here. Keep
		// the Xray and managed Nginx paths aligned after Nginx URI normalization.
		if err := ValidateXHTTPPath(spec.Path); err != nil {
			return Generated{}, err
		}
		spec.Path = normalizeXHTTPPath(spec.Path)
	}
	if spec.Transport == TransportWS {
		if err := ValidateWSPath(spec.Path); err != nil {
			return Generated{}, err
		}
	}
	for _, extra := range spec.ExtraTransports {
		if extra == TransportXHTTP {
			if err := ValidateXHTTPPath(spec.extraXHTTPPath); err != nil {
				return Generated{}, err
			}
			spec.extraXHTTPPath = normalizeXHTTPPath(spec.extraXHTTPPath)
		}
	}
	if spec.ServiceName == "" {
		// Bash randomises the gRPC service name too (grpc_path_set).
		segment, err := newRandomPathSegment()
		if err != nil {
			return Generated{}, err
		}
		spec.ServiceName = segment
	}
	if spec.Transport == TransportGRPC || spec.Transport == TransportMulti {
		if err := ValidateGRPCServiceName(spec.ServiceName); err != nil {
			return Generated{}, err
		}
	}
	for _, extra := range spec.ExtraTransports {
		if extra == TransportGRPC {
			if err := ValidateGRPCServiceName(spec.ServiceName); err != nil {
				return Generated{}, err
			}
		}
	}
	if spec.Mode == ModeTLS && spec.Domain == "" {
		return Generated{}, fmt.Errorf("tls mode requires --domain")
	}
	if spec.Domain != "" && !compat.RelayIsValidHost(spec.Domain) {
		// The domain also becomes part of the default certificate path and
		// Nginx server_name, so a path-like or malformed value must not pass.
		return Generated{}, fmt.Errorf("invalid domain %q", spec.Domain)
	}
	if (spec.CertFile == "") != (spec.KeyFile == "") {
		// A lone --cert or --cert-key would silently pair the operator's file
		// with the default half of the pair; refuse before filling defaults.
		return Generated{}, fmt.Errorf("cert and cert-key must be provided together")
	}
	if spec.CertFile == "" && spec.Domain != "" {
		// Bash installs one well-known pair under /etc/idleleo/cert and points
		// every TLS site at it; --cert/--key still override.
		spec.CertFile = DefaultCertFile
	}
	if spec.KeyFile == "" && spec.Domain != "" {
		spec.KeyFile = DefaultKeyFile
	}
	if spec.CertFile != "" {
		if err := ValidateConfigFilePath("cert", spec.CertFile); err != nil {
			return Generated{}, err
		}
		if err := ValidateConfigFilePath("cert-key", spec.KeyFile); err != nil {
			return Generated{}, err
		}
	}

	serverName := ""
	var realityTarget string
	var privateKey, publicKey, shortID, spiderX string
	var shortIDs []string
	if spec.Mode == ModeReality || spec.Mode == ModeRealityNginx || spec.Mode == ModeRealityBalance {
		spiderX = strings.TrimSpace(spec.LinkSpiderX)
		if spiderX == "" {
			// The default share URI stays free of spx (sharing a bare config
			// cannot know install metadata), but installs persist a per-user
			// disguise path in the identity sidecar and xray share applies it.
			generated, err := NewSpiderX()
			if err != nil {
				return Generated{}, err
			}
			spiderX = generated
		}
	}
	if spec.Mode == ModeReality || spec.Mode == ModeRealityNginx || spec.Mode == ModeRealityBalance {
		if len(spec.ServerNames) == 0 {
			if spec.Domain == "" {
				return Generated{}, fmt.Errorf("reality mode requires --server-name or --domain")
			}
			spec.ServerNames = []string{spec.Domain}
		}
		for _, sn := range spec.ServerNames {
			if !compat.RelayIsValidHost(sn) {
				return Generated{}, fmt.Errorf("invalid server name %q", sn)
			}
		}
		// Bash serverNames_set accepts exactly one hostname; the balance SNI
		// fragment is one "<name> reality;" line per name, so keep it single.
		if spec.Mode == ModeRealityBalance && len(spec.ServerNames) != 1 {
			return Generated{}, fmt.Errorf("reality-balance requires exactly one --server-name")
		}
		serverName = spec.ServerNames[0]
		realityTarget = spec.Target
		if realityTarget == "" {
			realityTarget = net.JoinHostPort(serverName, "443")
		}
		targetHost := realityTarget
		if host, port, splitErr := net.SplitHostPort(realityTarget); splitErr == nil {
			targetHost = host
			portNumber, convErr := strconv.Atoi(port)
			if convErr != nil || portNumber < 1 || portNumber > 65535 {
				return Generated{}, fmt.Errorf("invalid reality target %q: port must be 1-65535", realityTarget)
			}
		} else if strings.Contains(realityTarget, ":") && !strings.HasPrefix(realityTarget, "[") {
			return Generated{}, fmt.Errorf("invalid reality target %q: expected host:port", realityTarget)
		} else {
			// Xray rejects a Reality target without an explicit port; the Bash
			// default is 443, so normalize instead of emitting a broken config.
			targetHost = strings.Trim(realityTarget, "[]")
			realityTarget = net.JoinHostPort(targetHost, "443")
		}
		if !compat.RelayIsValidHost(strings.Trim(targetHost, "[]")) {
			return Generated{}, fmt.Errorf("invalid reality target host %q", targetHost)
		}
		flow := spec.Flow
		if flow == "" {
			flow = defaultRealityFlow
		}
		spec.Flow = flow
		var err error
		privateKey, publicKey, err = selectRealityKeys(spec.PrivateKey)
		if err != nil {
			return Generated{}, err
		}
		if spec.ShortIDs != nil {
			shortIDs = append([]string{}, spec.ShortIDs...)
		} else {
			shortID = spec.ShortID
			if shortID == "" {
				shortID, err = NewShortID()
				if err != nil {
					return Generated{}, err
				}
			}
			shortIDs = []string{shortID}
		}
		for _, id := range shortIDs {
			if !validShortID(id) {
				return Generated{}, fmt.Errorf("shortId must be 1-16 hex characters with even length (or empty)")
			}
		}
		if len(shortIDs) > 0 {
			shortID = shortIDs[0]
		} else {
			shortID = ""
		}
	} else {
		if spec.Flow != "" {
			return Generated{}, fmt.Errorf("flow is only valid for reality inbounds")
		}
		if spec.Mode == ModeTLS {
			serverName = spec.Domain
		}
	}

	inboundPort := spec.Port
	if spec.Mode == ModeTLS {
		// Bash gives the loopback Xray inbound a port from the transport pool and
		// lets Nginx own the public port. Sharing the public port makes Xray and
		// Nginx contend for the same TCP socket (any restart then fails).
		inboundPort = 0
	}
	if spec.Mode == ModeRealityBalance || spec.Mode == ModeRealityNginx {
		if err := validateBalance(spec); err != nil {
			return Generated{}, err
		}
		if spec.Mode == ModeRealityNginx || spec.BalanceRole == BalanceRolePrimary {
			// Bash keeps the Reality template port (9443) on the Xray inbound and
			// lets Nginx own the public port. Reusing the public port would make
			// Xray and Nginx fight over the same TCP port.
			inboundPort = realityBalanceBackendPort
		}
	}

	// Bash keeps added inbounds on loopback for TLS but exposes them on the
	// primary listen address for none and Reality (both rewrite every matched
	// tag after adding transports). Match that instead of forcing loopback.
	extraListen := extraListenFor(spec)
	// The picker's probe is a local availability check; a non-local listen
	// address can never be bound, so none keeps probing loopback while the
	// generated inbounds use the operator's address.
	probeListen := extraListen
	if spec.Mode == ModeNone {
		probeListen = "127.0.0.1"
	}
	picker := newPortPicker(probeListen, spec.Mode == ModeReality || spec.Mode == ModeRealityNginx,
		inboundPort, spec.PublicPort)
	picker.skipBind = spec.SkipPortProbe
	picker.preserved = spec.PreservedPorts
	defs, err := buildInboundDefs(spec, g.Transport, inboundPort, picker)
	if err != nil {
		return Generated{}, err
	}
	g.Warnings = append(g.Warnings, picker.warnings...)
	config := buildConfig(spec, defs, serverName, realityTarget, privateKey, shortIDs)

	// TLS fronted installs have no fixed inbound port, so inboundPort is zero
	// before the picker runs. Report the primary inbound port that was chosen;
	// `port=0` in the human/JSON output made the backend look unconfigured.
	reportedPort := inboundPort
	if reportedPort == 0 && len(defs) > 0 {
		reportedPort = defs[0].port
	}
	g.Port, g.PublicPort, g.Listen = reportedPort, spec.PublicPort, spec.Listen
	g.UUID, g.ShortID, g.ShortIDs, g.PrivateKey, g.PublicKey = spec.UUID, shortID, shortIDs, privateKey, publicKey
	g.IDC, g.SpiderX = spec.UUID5, spiderX
	g.ServerName, g.Target = serverName, realityTarget
	g.Users = []UserView{{Index: 0, UUID: spec.UUID, Email: spec.Email, Flow: spec.Flow, Level: 0, Primary: true}}
	g.Config = config

	shareHost := spec.Domain
	if spec.Mode == ModeNone {
		shareHost = spec.Listen
	} else if shareHost == "" {
		shareHost = serverName
	}
	if shareHost == "" {
		shareHost = spec.Listen
	}
	base := defs[0]
	g.ShareURI = buildShareURI(spec, base.transport, shareHost, publicKey, shortID, serverName)
	g.ClashYAML = buildClash(spec, base.transport, shareHost, publicKey, shortID, serverName, &g)
	// D-02: render the front listen lines with the detected capability profile.
	// A zero (unprobed) profile keeps the parity-default modern frontend.
	cap := spec.FrontNginx
	g.NginxConf = buildNginx(spec, cap, defs, serverName)
	if spec.Mode == ModeTLS {
		g.NginxFragments = buildTLSServerFragments(defs)
		g.NginxFragments["01-xray-80.conf"] = buildTLSRedirectNginx(spec, serverName)
		g.NginxFragments["02-xray-server.conf"] = buildTLSServerConf(defs)
	}
	if spec.Mode == ModeRealityNginx {
		// Bash Reality+Nginx renders the same SNI Guard stream block and
		// fragment set as a balance primary; only the Xray inbound port differs.
		g.NginxConf = buildRealityBalanceNginx(spec.PublicPort, balanceDenyPort(spec.UnknownSNIPolicy))
		g.NginxFragments = buildRealityBalanceFragments(spec, serverName)
	}
	if spec.Mode == ModeRealityBalance && spec.BalanceRole == BalanceRolePrimary {
		g.NginxConf = buildRealityBalanceNginx(spec.PublicPort, balanceDenyPort(spec.UnknownSNIPolicy))
		g.NginxFragments = buildRealityBalanceFragments(spec, serverName)
	}
	if g.Transport == TransportMulti {
		g.Warnings = append(g.Warnings, "multi-transport: only the primary inbound share URI is emitted; use 'xray share --inbound' for the others")
	}
	return g, nil
}

const defaultXHTTPPath = "/xhttp/"

// Bash reality_add_more draws the extra inbound ports at random from these
// pools. Go scans the same pools in ascending order instead, so the result is
// reproducible while still avoiding reserved and occupied ports.
const (
	extraPortMin = 10000
	extraPortMax = 10999
	xhttpPortMin = 11000
	xhttpPortMax = 11999
)

// canBindTCP reports whether the address is free right now. It is a variable so
// tests can simulate a busy port without touching the machine.
var canBindTCP = func(addr string, port int) bool {
	ln, err := net.Listen("tcp", net.JoinHostPort(addr, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

// PortAvailable reports whether listen:port can be bound right now. Deploy uses
// it to reject a fresh install whose public entry port is already taken instead
// of generating a config that cannot start.
func PortAvailable(listen string, port int) bool {
	if port <= 0 {
		return true
	}
	return canBindTCP(probeAddr(listen), port)
}

// portPicker hands out the added transport ports. Explicit values are
// validated and probed; automatic values scan the Bash pool and skip ports that
// are reserved, already assigned or in use.
type portPicker struct {
	used      map[int]bool
	preserved map[int]bool
	listen    string
	reserved  bool
	// skipBind is set for config adoption, where existing listeners are not
	// necessarily managed by this process. Range, duplicate and reserved-port
	// checks still apply.
	skipBind bool
	warnings []string
}

func newPortPicker(listen string, reserved bool, used ...int) *portPicker {
	p := &portPicker{used: map[int]bool{}, listen: listen, reserved: reserved}
	for _, port := range used {
		if port > 0 {
			p.used[port] = true
		}
	}
	return p
}

// probeAddr keeps net.Listen on a literal address; non-IP listen values are
// probed on the wildcard address instead of being mistaken for a busy port.
func probeAddr(listen string) string {
	if listen == "" {
		return "0.0.0.0"
	}
	if ip := net.ParseIP(strings.Trim(listen, "[]")); ip != nil {
		return ip.String()
	}
	return "0.0.0.0"
}

func (p *portPicker) pick(transport string, explicit int) (int, error) {
	lo, hi := extraPortMin, extraPortMax
	if transport == TransportXHTTP {
		lo, hi = xhttpPortMin, xhttpPortMax
	}
	if explicit != 0 {
		if explicit < 1 || explicit > 65535 {
			return 0, fmt.Errorf("%s port must be between 1 and 65535", transport)
		}
		if p.reserved && isRealityReservedPort(explicit) {
			return 0, fmt.Errorf("%s port %d is reserved for Reality internals (9403, 9404, 9443, 9444)", transport, explicit)
		}
		if p.used[explicit] {
			return 0, fmt.Errorf("%s port %d is already used by another inbound", transport, explicit)
		}
		if !p.skipBind && !p.preserved[explicit] && !canBindTCP(probeAddr(p.listen), explicit) {
			return 0, fmt.Errorf("%s port %d is already in use on %s", transport, explicit, p.listen)
		}
		p.used[explicit] = true
		return explicit, nil
	}
	for port := lo; port <= hi; port++ {
		if p.reserved && isRealityReservedPort(port) {
			continue
		}
		if p.used[port] {
			continue
		}
		if !p.skipBind && !canBindTCP(probeAddr(p.listen), port) {
			p.warnings = append(p.warnings, fmt.Sprintf("%s port %d is in use on %s; trying the next candidate", transport, port, p.listen))
			continue
		}
		p.used[port] = true
		return port, nil
	}
	return 0, fmt.Errorf("no free %s port available in %d-%d", transport, lo, hi)
}

// defaultRealityExtraEmail mirrors the per-transport emails Bash assigns to
// reality_add_more inbounds.
func defaultRealityExtraEmail(transport string) string {
	switch transport {
	case TransportWS:
		return "ws@hey.run"
	case TransportGRPC:
		return "me@hey.run"
	case TransportXHTTP:
		return "xhttp@hey.run"
	default:
		return defaultEmail
	}
}

func inboundTag(transport string) string {
	switch transport {
	case TransportWS:
		return "VLESS-ws-in"
	case TransportGRPC:
		return "VLESS-gRPC-in"
	case TransportXHTTP:
		return "VLESS-xhttp-in"
	default:
		return "VLESS-Reality-in"
	}
}

// buildInboundDefs returns the inbounds for the requested transport. The
// primary inbound always uses inboundPort so callers can address it by index 0.
// Added transports take their ports from picker.
func buildInboundDefs(spec Spec, transport string, inboundPort int, picker *portPicker) ([]inboundDef, error) {
	if inboundPort == 0 {
		// TLS mode: the primary inbound takes a port from the transport pool so
		// Nginx can hold the public port alone.
		primary := transport
		if transport == TransportMulti || transport == TransportWSXHTTP {
			primary = TransportWS
		}
		port, err := picker.pick(primary, spec.extraPort(primary))
		if err != nil {
			return nil, err
		}
		inboundPort = port
	}
	realityMode := spec.Mode == ModeReality || spec.Mode == ModeRealityNginx
	if transport != TransportMulti {
		if transport == TransportRaw {
			return []inboundDef{{tag: inboundTag(transport), transport: TransportRaw, port: inboundPort,
				listen: spec.Listen, email: spec.Email, flow: spec.Flow}}, nil
		}
		if transport == TransportWSXHTTP {
			defs := []inboundDef{}
			wsListen, wsEmail := spec.Listen, spec.Email
			if realityMode {
				defs = append(defs, inboundDef{tag: inboundTag(TransportRaw), transport: TransportRaw,
					port: inboundPort, listen: spec.Listen, email: spec.Email, flow: spec.Flow})
				wsPort, err := picker.pick(TransportWS, spec.WSPort)
				if err != nil {
					return nil, err
				}
				wsListen, wsEmail = extraListenFor(spec), "ws@hey.run"
				defs = append(defs, inboundDef{tag: inboundTag(TransportWS), transport: TransportWS,
					port: wsPort, listen: wsListen, email: wsEmail, path: spec.Path})
			} else {
				defs = append(defs, inboundDef{tag: inboundTag(TransportWS), transport: TransportWS,
					port: inboundPort, listen: wsListen, email: wsEmail, path: spec.Path})
			}
			xhttpPort, err := picker.pick(TransportXHTTP, spec.XHTTPPort)
			if err != nil {
				return nil, err
			}
			defs = append(defs, inboundDef{tag: inboundTag(TransportXHTTP), transport: TransportXHTTP,
				port: xhttpPort, listen: extraListenFor(spec), email: "xhttp@hey.run",
				path: spec.extraXHTTPPath})
			return defs, nil
		}
		if realityMode {
			// Bash reality_add_more: the Reality raw inbound remains the primary
			// entry and the selected transport is appended on its own port.
			extraPort, err := picker.pick(transport, spec.extraPort(transport))
			if err != nil {
				return nil, err
			}
			return []inboundDef{
				{tag: inboundTag(TransportRaw), transport: TransportRaw, port: inboundPort,
					listen: spec.Listen, email: spec.Email, flow: spec.Flow},
				{tag: inboundTag(transport), transport: transport, port: extraPort,
					listen: spec.Listen, email: defaultRealityExtraEmail(transport),
					path: spec.Path, serviceName: spec.ServiceName},
			}, nil
		}
		defs := []inboundDef{{
			tag: inboundTag(transport), transport: transport, port: inboundPort, listen: spec.Listen,
			email: spec.Email, path: spec.Path, serviceName: spec.ServiceName,
		}}
		for _, extra := range spec.ExtraTransports {
			if extra == transport {
				return nil, fmt.Errorf("transport %q is already configured", extra)
			}
			extraPort, err := picker.pick(extra, spec.extraPort(extra))
			if err != nil {
				return nil, err
			}
			defs = append(defs, inboundDef{
				tag: inboundTag(extra), transport: extra, port: extraPort, listen: extraListenFor(spec),
				email: defaultRealityExtraEmail(extra), path: spec.extraTransportPath(extra, spec.Transport),
				serviceName: spec.ServiceName,
			})
		}
		return defs, nil
	}
	reality := spec.Mode == ModeReality || spec.Mode == ModeRealityNginx
	defs := make([]inboundDef, 0, 4)
	if reality {
		defs = append(defs, inboundDef{tag: inboundTag(TransportRaw), transport: TransportRaw,
			port: inboundPort, listen: spec.Listen, email: spec.Email, flow: spec.Flow})
	} else {
		defs = append(defs, inboundDef{tag: inboundTag(TransportWS), transport: TransportWS,
			port: inboundPort, listen: spec.Listen, email: spec.Email, path: spec.Path})
	}
	// Bash keeps added inbounds on loopback for none/TLS but exposes them on
	// the primary listen address for Reality (reality_add_more runs after the
	// 0.0.0.0 rewrite). Match that instead of forcing loopback everywhere.
	extraListen := extraListenFor(spec)
	if reality {
		wsPort, err := picker.pick(TransportWS, spec.WSPort)
		if err != nil {
			return nil, err
		}
		defs = append(defs, inboundDef{tag: inboundTag(TransportWS), transport: TransportWS,
			port: wsPort, listen: extraListen, email: "ws@hey.run", path: spec.Path})
	}
	grpcPort, err := picker.pick(TransportGRPC, spec.GRPCPort)
	if err != nil {
		return nil, err
	}
	defs = append(defs, inboundDef{tag: inboundTag(TransportGRPC), transport: TransportGRPC,
		port: grpcPort, listen: extraListen, email: "me@hey.run",
		serviceName: spec.ServiceName})
	xhttpPort, err := picker.pick(TransportXHTTP, spec.XHTTPPort)
	if err != nil {
		return nil, err
	}
	defs = append(defs, inboundDef{tag: inboundTag(TransportXHTTP), transport: TransportXHTTP,
		port: xhttpPort, listen: extraListen, email: "xhttp@hey.run",
		path: spec.extraXHTTPPath})
	return defs, nil
}

func buildConfig(spec Spec, defs []inboundDef, serverName, target, privateKey string, shortIDs []string) []byte {
	inbounds := make([]any, 0, len(defs))
	tags := make([]any, 0, len(defs))
	for _, def := range defs {
		client := map[string]any{
			"id":    spec.UUID,
			"level": 0,
			"email": def.email,
		}
		if def.flow != "" {
			client["flow"] = def.flow
		}
		stream := map[string]any{"security": "none", "network": def.transport}
		switch def.transport {
		case TransportWS:
			stream["wsSettings"] = map[string]any{"path": def.path}
		case TransportGRPC:
			stream["grpcSettings"] = map[string]any{
				"serviceName": def.serviceName, "multiMode": true, "idle_timeout": 20,
			}
		case TransportXHTTP:
			stream["xhttpSettings"] = map[string]any{"path": def.path, "mode": "auto"}
		case TransportRaw:
			stream["security"] = "reality"
			stream["realitySettings"] = map[string]any{
				"target":       target,
				"serverNames":  spec.ServerNames,
				"privateKey":   privateKey,
				"shortIds":     shortIDsAny(shortIDs),
				"minClientVer": "1.0.0",
			}
		}
		inbounds = append(inbounds, map[string]any{
			"tag":      def.tag,
			"port":     def.port,
			"listen":   def.listen,
			"protocol": "vless",
			"settings": map[string]any{
				"clients":    []any{client},
				"decryption": "none",
			},
			"streamSettings": stream,
		})
		tags = append(tags, def.tag)
	}
	root := map[string]any{
		"log": map[string]any{
			"access":   "/var/log/xray/access.log",
			"error":    "/var/log/xray/error.log",
			"loglevel": "warning",
		},
		"inbounds": inbounds,
		"outbounds": []any{
			map[string]any{
				"protocol": "freedom",
				"tag":      "direct",
				"streamSettings": map[string]any{
					"sockopt": map[string]any{"domainStrategy": "UseIPv4v6"},
				},
			},
			map[string]any{"protocol": "blackhole", "tag": "blocked"},
		},
		"dns": map[string]any{
			"servers": []any{
				"https+local://dns.google/dns-query",
				"https+local://cloudflare-dns.com/dns-query",
				"https+local://doh.opendns.com/dns-query",
				"208.67.222.222",
				"8.8.8.8",
				"1.1.1.1",
				"localhost",
			},
			"disableCache": false,
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules": []any{map[string]any{
				"type":        "field",
				"inboundTag":  tags,
				"outboundTag": "direct",
			}},
		},
	}
	return mustJSON(root)
}

// shortIDsAny renders the accepted-sid list without turning an explicit empty
// list into JSON null: Xray needs an array so "shortIds": [] stays meaningful.
func shortIDsAny(ids []string) []any {
	out := make([]any, 0, len(ids))
	for _, id := range ids {
		out = append(out, id)
	}
	return out
}

// linkFingerprint is the link-only uTLS fingerprint. It has no server-side
// meaning; Reality accepts any client fingerprint.
func linkFingerprint(spec Spec) string {
	if fp := strings.TrimSpace(spec.LinkFingerprint); fp != "" {
		return fp
	}
	return "chrome"
}

func buildShareURI(spec Spec, transport, host, publicKey, shortID, serverName string) string {
	q := func(v string) string { return strings.TrimRight(compat.VLESSURLQuote(v), "\n") }
	h := strings.TrimSpace(compat.FormatURIAuthorityHost(host))
	port := spec.PublicPort
	if port == 0 {
		port = spec.Port
	}
	params := []string{"encryption=none"}
	name := "idleleo-" + spec.Mode
	switch transport {
	case TransportRaw:
		params = append(params,
			"flow="+q(spec.Flow),
			"security=reality",
			"sni="+q(serverName),
			"fp="+q(linkFingerprint(spec)),
			"pbk="+publicKey,
			"sid="+q(shortID),
		)
		if spx := strings.TrimSpace(spec.LinkSpiderX); spx != "" {
			params = append(params, "spx="+q(spx))
		}
		params = append(params, "type=raw")
	case TransportWS:
		params = append(params, "security="+securityName(spec.Mode))
		if serverName != "" {
			params = append(params, "sni="+q(serverName))
		}
		params = append(params,
			"type=ws",
			"path="+q(spec.Path),
			"host="+q(host),
		)
	case TransportGRPC:
		params = append(params, "security="+securityName(spec.Mode))
		if serverName != "" {
			params = append(params, "sni="+q(serverName))
		}
		params = append(params,
			"type=grpc",
			"serviceName="+q(spec.ServiceName),
		)
	case TransportXHTTP:
		params = append(params, "security="+securityName(spec.Mode))
		if serverName != "" {
			params = append(params, "sni="+q(serverName))
		}
		params = append(params,
			"type=xhttp",
			"path="+q(spec.Path),
			"host="+q(host),
		)
	}
	return fmt.Sprintf("vless://%s@%s:%d?%s#%s", spec.UUID, h, port, strings.Join(params, "&"), q(name))
}

func securityName(mode string) string {
	if mode == ModeTLS {
		return "tls"
	}
	return "none"
}

func buildClash(spec Spec, transport, host, publicKey, shortID, serverName string, g *Generated) string {
	if transport == TransportXHTTP {
		g.Warnings = append(g.Warnings, "clash-xhttp-unsupported")
		return ""
	}
	network := "ws"
	if transport == TransportGRPC {
		network = "grpc"
	}
	if transport == TransportRaw {
		network = "tcp"
	}
	var b strings.Builder
	b.WriteString("proxies:\n")
	fmt.Fprintf(&b, "  - name: %q\n", "idleleo-"+spec.Mode)
	b.WriteString("    type: vless\n")
	fmt.Fprintf(&b, "    server: %s\n", yamlValue(host))
	fmt.Fprintf(&b, "    port: %d\n", spec.PublicPort)
	fmt.Fprintf(&b, "    uuid: %s\n", spec.UUID)
	fmt.Fprintf(&b, "    network: %s\n", network)
	b.WriteString("    udp: true\n")
	if spec.Mode == ModeTLS {
		b.WriteString("    tls: true\n")
		fmt.Fprintf(&b, "    servername: %s\n", yamlValue(serverName))
	} else if spec.Mode == ModeReality || spec.Mode == ModeRealityNginx || spec.Mode == ModeRealityBalance {
		b.WriteString("    tls: true\n")
		fmt.Fprintf(&b, "    servername: %s\n", yamlValue(serverName))
		fmt.Fprintf(&b, "    flow: %s\n", spec.Flow)
		fmt.Fprintf(&b, "    client-fingerprint: %s\n", linkFingerprint(spec))
		b.WriteString("    reality-opts:\n")
		fmt.Fprintf(&b, "      public-key: %s\n", publicKey)
		fmt.Fprintf(&b, "      short-id: %s\n", shortID)
		if spx := strings.TrimSpace(spec.LinkSpiderX); spx != "" {
			fmt.Fprintf(&b, "      spider-x: %s\n", spx)
		}
	}
	if transport == TransportWS {
		b.WriteString("    ws-opts:\n")
		fmt.Fprintf(&b, "      path: %s\n", yamlValue(spec.Path))
		if spec.Mode == ModeTLS {
			b.WriteString("      headers:\n")
			fmt.Fprintf(&b, "        Host: %s\n", yamlValue(spec.Domain))
		}
	}
	if transport == TransportGRPC {
		b.WriteString("    grpc-opts:\n")
		fmt.Fprintf(&b, "      grpc-service-name: %s\n", yamlValue(spec.ServiceName))
	}
	return b.String()
}

func yamlValue(v string) string {
	q := strings.TrimSpace(compat.YAMLQuoteScalar(v))
	// compat.YAMLQuoteScalar returns a trailing newline for plain scalars.
	return strings.TrimRight(q, "\n")
}

func buildNginx(spec Spec, cap NginxCapabilities, defs []inboundDef, serverName string) string {
	if spec.Mode != ModeTLS {
		return ""
	}
	var sites strings.Builder
	for _, def := range defs {
		switch def.transport {
		case TransportWS:
			fmt.Fprintf(&sites, `    location %s {
        proxy_redirect off;
        proxy_http_version 1.1;
        proxy_connect_timeout 60s;
        proxy_send_timeout 720m;
        proxy_read_timeout 720m;
        proxy_buffering off;
        client_max_body_size 0;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $http_host;
        proxy_pass http://xray-ws-server;
    }
`, def.path)
		case TransportGRPC:
			fmt.Fprintf(&sites, `    location /%s {
        grpc_connect_timeout 60s;
        grpc_read_timeout 720m;
        grpc_send_timeout 720m;
        proxy_redirect off;
        proxy_http_version 1.1;
        proxy_connect_timeout 60s;
        proxy_send_timeout 720m;
        proxy_read_timeout 720m;
        proxy_buffering off;
        client_max_body_size 0;
        grpc_set_header X-Real-IP $remote_addr;
        grpc_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        grpc_set_header Early-Data $ssl_early_data;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header Host $http_host;
        grpc_pass grpc://xray-grpc-server;
    }
`, def.serviceName)
		case TransportXHTTP:
			fmt.Fprintf(&sites, `    location %s {
        grpc_connect_timeout 60s;
        grpc_read_timeout 720m;
        grpc_send_timeout 720m;
        grpc_set_header X-Real-IP $remote_addr;
        grpc_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        grpc_set_header Early-Data $ssl_early_data;
        grpc_set_header Host $host;
        client_max_body_size 0;
        grpc_pass grpc://xray-xhttp-server;
    }
`, def.path)
		}
	}
	// D-02: legacy builds (stock 1.18) speak `listen ... ssl http2;` and reject
	// the standalone `http2 on;` directive and any QUIC listener. Modern builds
	// (>="1.25.1) split the http2 flag onto its own directive; QUIC listeners
	// are only emitted when HTTP/3 was compiled in.
	listen := frontListenDirectives(spec.PublicPort, cap)
	return fmt.Sprintf(`# Managed by Xray_bash_onekey (Go). Do not edit by hand.
server {
%s
    set_real_ip_from      127.0.0.1;
    real_ip_header        X-Forwarded-For;
    real_ip_recursive     on;
    ssl_certificate       %[2]s;
    ssl_certificate_key   %[3]s;
    ssl_protocols         TLSv1.3;
    ssl_ciphers           ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305;
    ssl_ecdh_curve        X25519:prime256v1:secp384r1;
    server_name           %[4]s;
    root /var/www/html;
    error_page 403 https://hey.run/helloworld;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 1d;
    ssl_session_tickets off;
    ssl_early_data on;
    ssl_prefer_server_ciphers on;
    add_header Strict-Transport-Security "max-age=31536000";

%[5]s
    location / {
        return 403;
    }
}
`, listen, spec.CertFile, spec.KeyFile, serverName, sites.String())
}

// buildTLSRedirectNginx renders the Bash 01-xray-80.conf ACME + redirect site.
func buildTLSRedirectNginx(spec Spec, serverName string) string {
	redirect := serverName
	if spec.PublicPort != 443 {
		redirect = fmt.Sprintf("%s:%d", serverName, spec.PublicPort)
	}
	return fmt.Sprintf(`# Managed by Xray_bash_onekey (Go). Do not edit by hand.
server {
    listen %d;
    listen [::]:%d;
    server_name %s;

    location ^~ /.well-known/acme-challenge/ {
        root /etc/idleleo/conf;
        default_type "text/plain";
        allow all;
    }
    location = /.well-known/acme-challenge/ {
        return 404;
    }

    location / {
        return 301 https://%s$request_uri;
    }
}
`, spec.RedirectPort, spec.RedirectPort, serverName, redirect)
}

// buildTLSServerConf renders the Bash 02-xray-server.conf upstream blocks.
func buildTLSServerConf(defs []inboundDef) string {
	var b strings.Builder
	b.WriteString("# Managed by Xray_bash_onekey (Go). Do not edit by hand.\n")
	seen := map[string]bool{}
	for _, def := range defs {
		if seen[def.transport] {
			continue
		}
		seen[def.transport] = true
		fmt.Fprintf(&b, `upstream xray-%s-server {
    include /etc/idleleo/conf/nginx/*.%sServers;
}

`, def.transport, def.transport)
	}
	return b.String()
}

// buildTLSServerFragments renders the Bash 127.0.0.1.<transport>Servers files.
func buildTLSServerFragments(defs []inboundDef) map[string]string {
	frags := map[string]string{}
	for _, def := range defs {
		name := "127.0.0.1." + def.transport + "Servers"
		frags[name] = fmt.Sprintf("server 127.0.0.1:%d weight=50 max_fails=2 fail_timeout=10;\n", def.port)
	}
	return frags
}

// RealityReservedPortError identifies an operator-facing port rejected by the
// Reality port policy while preserving the CLI diagnostic text.
type RealityReservedPortError struct {
	Port   int
	Public bool
}

func (e *RealityReservedPortError) Error() string {
	port := "port"
	if e.Public {
		port = "public port"
	}
	return fmt.Sprintf("%s %d is reserved for Reality internals (9403, 9404, 9443, 9444)", port, e.Port)
}

func isRealityReservedPort(p int) bool {
	switch p {
	case 9403, 9404, 9443, 9444:
		return true
	}
	return false
}

func validateBalance(spec Spec) error {
	// Bash writes one <host>.<suffix> file per backend, so a host can only hold
	// one port. The local 127.0.0.1:9443 line already owns that host's file.
	owner := map[string]string{"127.0.0.1": strconv.Itoa(realityBalanceBackendPort)}
	for _, raw := range spec.Backends {
		backend := strings.TrimSpace(raw)
		host, portStr, err := net.SplitHostPort(backend)
		if err != nil {
			return fmt.Errorf("invalid backend %q: expected host:port", raw)
		}
		host = strings.Trim(host, "[]")
		if err := validateBalanceHost(host); err != nil {
			return err
		}
		if !compat.RelayIsValidHost(host) {
			return fmt.Errorf("invalid backend host %q", host)
		}
		port, convErr := strconv.Atoi(portStr)
		if convErr != nil || port < 1 || port > 65535 {
			return fmt.Errorf("invalid backend port in %q", raw)
		}
		if prev, ok := owner[host]; ok {
			if prev == portStr {
				continue // duplicate host:port is deduplicated, not an error
			}
			return fmt.Errorf("backend host %q appears twice (%s and %s); the Bash fragment model keeps one file per host, so use one port per host", host, prev, portStr)
		}
		owner[host] = portStr
	}
	if spec.BalanceRole == BalanceRoleSecondary && len(spec.Backends) > 0 {
		return fmt.Errorf("reality-balance secondary has no Nginx front; --backend is primary only")
	}
	switch spec.UnknownSNIPolicy {
	case "", "isolate", "reject":
	case "decoy":
		return fmt.Errorf("unknown-sni-policy decoy needs pre-existing decoy cert/site artifacts and is not generated by the Go CLI")
	default:
		return fmt.Errorf("unsupported unknown-sni-policy %q", spec.UnknownSNIPolicy)
	}
	return nil
}

// validateBalanceHost restricts a backend host to the characters that are safe
// both in "server host:port;" and as a Bash-style <host>.realityServers file
// name. "/", whitespace and ".." are rejected so a host cannot escape the
// fragment directory or inject an Nginx directive.
func validateBalanceHost(host string) error {
	if host == "" || strings.Contains(host, "..") {
		return fmt.Errorf("invalid backend host %q: expected an IPv4 address, DNS name or IPv6 address", host)
	}
	for _, r := range host {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '_', r == ':', r == '-':
		default:
			return fmt.Errorf("invalid backend host %q: only [A-Za-z0-9._:-] is allowed", host)
		}
	}
	return nil
}

func balanceDenyPort(policy string) int {
	if policy == "reject" {
		return 9404
	}
	return 9403
}

// buildRealityBalanceNginx renders the Bash nginx_reality_conf_add stream
// block verbatim, with the operator port applied by modify_nginx_port. Paths
// are the Bash-owned /etc/idleleo and /usr/local/nginx locations so a Go
// deployment and a Bash deployment include the same fragments.
func buildRealityBalanceNginx(publicPort, denyPort int) string {
	return fmt.Sprintf(`
stream {
    map $ssl_preread_protocol $is_valid_protocol {
        #TLSv1.2    1;
        TLSv1.3    1;
        default    0;
    }

    map $ssl_preread_server_name $sni_upstream {
        include /etc/idleleo/conf/nginx/*.serverNames;
        default deny;
    }

    map "$sni_upstream:$is_valid_protocol" $final_upstream {
        # 格式：上游名称:协议标记 => 最终上游
        ~^reality:1$     reality;
        default          deny;
    }

    map $final_upstream $is_abnormal {
        deny    1;
        default 0;
    }

    map "$sni_upstream:$is_valid_protocol" $error_type {
        ~^reality:0$     "tls_error";
        ~^deny:1$        "sni_error";
        ~^deny:0$        "tls_sni_error";
        default          "other_error";
    }

    map $error_type $is_tls_error {
        "tls_error"      1;
        #"tls_sni_error"  1;
        default          0;
    }

    map $error_type $is_sni_error {
        "sni_error"      1;
        "tls_sni_error"  1;
        default          0;
    }

    upstream reality {
        include /etc/idleleo/conf/nginx/*.realityServers;
    }

    upstream deny {
        server 127.0.0.1:%d;
    }

    log_format tls_error_log '$remote_addr [$time_local] "$ssl_preread_server_name" '
                             '$ssl_preread_protocol $status';

    log_format sni_error_log '$remote_addr [$time_local] "$ssl_preread_server_name" '
                             '$ssl_preread_protocol $status';

    server {
        listen %d reuseport so_keepalive=on backlog=65535;
        proxy_pass $final_upstream;
        ssl_preread on;
        proxy_connect_timeout 5s;
        proxy_timeout 300s;
        access_log /usr/local/nginx/logs/tls_error.log tls_error_log buffer=8k flush=3s if=$is_tls_error;
        access_log /usr/local/nginx/logs/sni_error.log sni_error_log buffer=8k flush=3s if=$is_sni_error;
    }
}
`, denyPort, publicPort)
}

// buildRealityBalanceFragments returns the files Bash writes beside the
// stream config. Bash keeps one file per backend host, so the local front line
// lives in 127.0.0.1.realityServers and every --backend host gets its own
// <host>.realityServers fragment.
func buildRealityBalanceFragments(spec Spec, serverName string) map[string]string {
	// Bash always keeps the local 127.0.0.1:9443 backend line and appends
	// operator-added servers; --backend never replaces the primary.
	primary := net.JoinHostPort("127.0.0.1", strconv.Itoa(realityBalanceBackendPort))
	line := func(backend string) string {
		return fmt.Sprintf("server %s weight=50 max_fails=2 fail_timeout=10;\n", backend)
	}
	frags := map[string]string{
		"127.0.0.1.realityServers":  line(primary),
		serverName + ".serverNames": serverName + " reality;\n",
	}
	seen := map[string]bool{primary: true}
	for _, raw := range spec.Backends {
		backend := strings.TrimSpace(raw)
		if seen[backend] {
			continue
		}
		seen[backend] = true
		// validateBalance already rejected malformed entries and a second port
		// on the same host, so the file name cannot collide here.
		host, _, err := net.SplitHostPort(backend)
		if err != nil {
			continue
		}
		frags[strings.Trim(host, "[]")+".realityServers"] = line(backend)
	}
	if spec.UnknownSNIPolicy == "" || spec.UnknownSNIPolicy == "isolate" {
		frags["03-isolate.conf"] = `# isolate 策略 - 由 SNI Guard 自动生成，未知 SNI 流量回落到此 server 触发 TLS alert
server {
    listen 127.0.0.1:9403 ssl;
    ssl_reject_handshake on;
    access_log off;
    error_log /dev/null;
}
`
	}
	return frags
}

// NewUUID returns a random RFC 4122 version 4 UUID.
func NewUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// UUIDv5 derives an RFC 4122 v5 UUID in the all-zero namespace, matching
// Bash UUIDv5_tranc exactly (python uuid.uuid5(UUID(int=0), name)).
func UUIDv5Default(name string) string {
	namespace := [16]byte{}
	h := sha1.New()
	h.Write(namespace[:])
	h.Write([]byte(name))
	sum := h.Sum(nil)
	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = (b[6] & 0x0f) | 0x50
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// NewIDC returns a random UUIDv5 mapping string (hex, within Bash's 30-char
// custom limit). Bash uses md5(urandom) truncated to random_num 4-15 chars.
func NewIDC() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:])[:16], nil
}

// NewSpiderX returns a random disguise path from the four Bash templates.
func NewSpiderX() (string, error) {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	var raw [9]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	var seg [8]byte
	for i := range seg {
		seg[i] = alphabet[int(raw[i])%len(alphabet)]
	}
	switch int(raw[8]) % 4 {
	case 0:
		return "/assets/" + string(seg[:]) + ".css", nil
	case 1:
		return "/static/" + string(seg[:]) + ".js", nil
	case 2:
		return "/docs/" + string(seg[:]) + "/index.html", nil
	default:
		return "/api/status/" + string(seg[:]), nil
	}
}

// NewShortID returns 16 hex characters, matching the Bash shortId shape
// (openssl rand -hex 8).
func NewShortID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// newRandomPathSegment returns 4-15 lowercase hex characters, matching Bash
// random_num (4..15) applied to an md5 hex digest.
func newRandomPathSegment() (string, error) {
	var n [1]byte
	if _, err := rand.Read(n[:]); err != nil {
		return "", err
	}
	length := 4 + int(n[0])%12
	raw := make([]byte, (length+1)/2)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw)[:length], nil
}

// validateListenAddress accepts only an IP literal without a zone. Hostnames
// and bracketed/zoned forms cannot be bound by Xray and previously produced a
// config that only failed at service start.
func validateListenAddress(listen string) error {
	addr, err := netip.ParseAddr(strings.Trim(listen, "[]"))
	if err != nil || addr.Zone() != "" {
		return fmt.Errorf("invalid listen address %q: expected an IP literal without a zone", listen)
	}
	return nil
}

// NewRealityKeys returns one base64url X25519 private/public pair in the
// encoding Xray expects.
func NewRealityKeys() (string, string, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(key.Bytes()), enc.EncodeToString(key.PublicKey().Bytes()), nil
}

func selectRealityKeys(privateKey string) (string, string, error) {
	if privateKey != "" {
		raw, err := base64.RawURLEncoding.DecodeString(privateKey)
		if err != nil || len(raw) != 32 {
			return "", "", fmt.Errorf("privateKey must be 32-byte base64url")
		}
		key, err := ecdh.X25519().NewPrivateKey(raw)
		if err != nil {
			return "", "", err
		}
		return privateKey, base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), nil
	}
	return NewRealityKeys()
}

// DerivePublicKey returns the Xray public key for a stored private key.
func DerivePublicKey(privateKey string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(privateKey))
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("privateKey must be 32-byte base64url")
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

func validUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
				return false
			}
		}
	}
	return true
}

// validShortID accepts 1-16 hex characters with even length. The empty string
// is a valid entry (Xray allows an empty sid); an empty *list* is different and
// is handled by the caller.
func validShortID(s string) bool {
	if s == "" {
		return true
	}
	if len(s) > 16 || len(s)%2 != 0 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func isLoopback(host string) bool {
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	return addr.IsLoopback()
}

func mustJSON(root map[string]any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(root); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func (s Spec) extraTransportPath(extra, primary string) string {
	switch extra {
	case TransportWS:
		if primary == TransportXHTTP {
			return defaultPath
		}
		return s.Path
	case TransportXHTTP:
		return s.extraXHTTPPath
	default:
		return ""
	}
}
