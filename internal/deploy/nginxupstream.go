package deploy

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/hello-yunshu/Xray_bash_onekey/internal/netcfg"
	"github.com/hello-yunshu/Xray_bash_onekey/internal/xraycfg"
)

// UpstreamFragmentSpec is a guided upstream creation request (N-03). It
// generates a valid nginx stream `server` block and optionally adds the TCP
// port through the same transactional firewall manager used by install.
type UpstreamFragmentSpec struct {
	Root                 string
	AllowContainerWrites bool
	Upstream             string
	Host                 string
	Port                 int
	Weight               int
	ManageFirewall       bool
}

// AddUpstreamFragment validates guided input, writes the generated server
// block with nginx -t/reload rollback, then ensures the TCP port in the managed
// firewall set. If firewall reconciliation fails after the fragment was
// accepted, the fragment is removed and nginx is reloaded back to its prior
// state. Repeating the same request is idempotent.
func AddUpstreamFragment(ctx context.Context, spec UpstreamFragmentSpec) ([]NginxFragmentFile, string, int, []string, error) {
	upstream := strings.TrimSpace(spec.Upstream)
	if upstream == "" {
		upstream = "reality"
	}
	suffix, ok := upstreamFragmentSuffix(upstream)
	if !ok {
		return nil, "", 0, nil, fmt.Errorf("upstream %q must be reality, ws, grpc, or xhttp", spec.Upstream)
	}
	host := strings.TrimSpace(spec.Host)
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if strings.ContainsAny(host, " \t\r\n;{}") {
		return nil, "", 0, nil, fmt.Errorf("invalid upstream host %q", spec.Host)
	}
	if net.ParseIP(host) == nil {
		if !xraycfg.ValidHostname(host) {
			return nil, "", 0, nil, fmt.Errorf("invalid upstream host %q", spec.Host)
		}
	}
	if spec.Port < 1 || spec.Port > 65535 {
		return nil, "", 0, nil, fmt.Errorf("invalid upstream port %d: want 1-65535", spec.Port)
	}
	weight := spec.Weight
	if weight == 0 {
		weight = 50
	}
	if weight < 1 || weight > 1000 {
		return nil, "", 0, nil, fmt.Errorf("invalid upstream weight %d: want 1-1000", weight)
	}
	authority := net.JoinHostPort(host, strconv.Itoa(spec.Port))
	content := fmt.Sprintf("server %s weight=%d max_fails=2 fail_timeout=10;\n", authority, weight)
	base := strings.ReplaceAll(host, ":", "_")
	name := base + suffix
	files, path, warnings, err := WriteNginxFragment(ctx, NginxFileSpec{
		Root: spec.Root, AllowContainerWrites: spec.AllowContainerWrites,
		Name: name, Upstream: upstream, Content: content,
	})
	if err != nil {
		return nil, "", 0, nil, err
	}
	if !spec.ManageFirewall {
		return files, path, 0, warnings, nil
	}
	report, fwErr := netcfgEnsurePort(ctx, spec.Root, spec.Port, nil, spec.AllowContainerWrites)
	if fwErr != nil {
		_, _, removeWarnings, removeErr := RemoveNginxFragment(ctx, NginxFileSpec{
			Root: spec.Root, AllowContainerWrites: spec.AllowContainerWrites, Name: name,
		})
		warnings = append(warnings, "firewall update failed; the new upstream fragment was rolled back")
		if removeErr != nil {
			return nil, "", 0, warnings, fmt.Errorf("firewall update failed: %v; fragment rollback also failed: %v", fwErr, removeErr)
		}
		warnings = append(warnings, removeWarnings...)
		return nil, "", 0, warnings, fmt.Errorf("firewall update failed and the new fragment was rolled back: %w", fwErr)
	}
	warnings = append(warnings, report.Warnings...)
	return files, path, spec.Port, warnings, nil
}

func upstreamFragmentSuffix(upstream string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(upstream)) {
	case "reality":
		return ".realityServers", true
	case "ws", "websocket":
		return ".wsServers", true
	case "grpc":
		return ".grpcServers", true
	case "xhttp":
		return ".xhttpServers", true
	default:
		return "", false
	}
}

// netcfgEnsurePort is a seam so deploy tests can prove the firewall call and
// rollback contract without touching the host ruleset.
var netcfgEnsurePort = netcfg.EnsurePort
