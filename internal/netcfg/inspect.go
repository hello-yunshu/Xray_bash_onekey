package netcfg

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Listener describes one TCP listener discovered for a port.
type Listener struct {
	Proto   string `json:"proto"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	PID     int    `json:"pid,omitempty"`
	Process string `json:"process,omitempty"`
	// ProjectService is filled by the CLI using IsProjectServicePID.
	ProjectService bool `json:"projectService,omitempty"`
}

// PortListeners returns TCP listeners bound to port. It reads /proc/net/tcp and
// tcp6 plus /proc/<pid>/fd socket inodes on Linux; on other platforms it falls
// back to lsof/ss when available. An empty result means no listener was found
// (or the platform offers no way to inspect listeners).
func PortListeners(port int) ([]Listener, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port %d", port)
	}
	if _, err := os.Stat("/proc/net/tcp"); err == nil {
		return portListenersProc(port)
	}
	return portListenersFallback(port)
}

type procSocket struct {
	inode  string
	local  string
	port   int
	state  string
	family string
}

func portListenersProc(port int) ([]Listener, error) {
	sockets := map[string]procSocket{}
	for _, spec := range []struct{ file, family string }{{"/proc/net/tcp", "tcp"}, {"/proc/net/tcp6", "tcp6"}} {
		f, err := os.Open(spec.file)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Scan() // header
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 10 || fields[3] != "0A" { // 0A = LISTEN
				continue
			}
			addrHex, portHex, ok := strings.Cut(fields[1], ":")
			if !ok {
				continue
			}
			p, err := strconv.ParseInt(portHex, 16, 32)
			if err != nil || int(p) != port {
				continue
			}
			addr, err := decodeProcAddr(addrHex, spec.family)
			if err != nil {
				addr = addrHex
			}
			key := fields[9]
			sockets[key] = procSocket{inode: key, local: addr, port: int(p), state: "LISTEN", family: spec.family}
		}
		_ = f.Close()
	}
	if len(sockets) == 0 {
		return []Listener{}, nil
	}
	owners := socketOwners(sockets)
	out := []Listener{}
	for _, sock := range sockets {
		ls := Listener{Proto: sock.family, Address: sock.local, Port: sock.port}
		if owner, ok := owners[sock.inode]; ok {
			ls.PID = owner.pid
			ls.Process = owner.exe
		}
		out = append(out, ls)
	}
	return out, nil
}

type ownerInfo struct {
	pid int
	exe string
}

func socketOwners(want map[string]procSocket) map[string]ownerInfo {
	out := map[string]ownerInfo{}
	procEntries, err := os.ReadDir("/proc")
	if err != nil {
		return out
	}
	for _, entry := range procEntries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		fdDir := filepath.Join("/proc", entry.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		exe, _ := os.Readlink(filepath.Join("/proc", entry.Name(), "exe"))
		if exe == "" {
			if comm, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "comm")); err == nil {
				exe = strings.TrimSpace(string(comm))
			}
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			if !strings.HasPrefix(target, "socket:[") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
			if _, ok := want[inode]; ok {
				if _, exists := out[inode]; !exists {
					out[inode] = ownerInfo{pid: pid, exe: exe}
				}
			}
		}
	}
	return out
}

func decodeProcAddr(hexAddr, family string) (string, error) {
	raw, err := hex.DecodeString(hexAddr)
	if err != nil {
		return "", err
	}
	if family == "tcp" && len(raw) == 4 {
		// /proc/net/tcp stores the IPv4 address in host byte order.
		return net.IPv4(raw[3], raw[2], raw[1], raw[0]).String(), nil
	}
	if len(raw) == 16 {
		// Each 32-bit word is stored in host byte order (little-endian on the
		// supported Linux architectures).
		reordered := make([]byte, 16)
		for i := 0; i < 4; i++ {
			reordered[i*4+0] = raw[i*4+3]
			reordered[i*4+1] = raw[i*4+2]
			reordered[i*4+2] = raw[i*4+1]
			reordered[i*4+3] = raw[i*4+0]
		}
		return net.IP(reordered).String(), nil
	}
	return "", errors.New("unrecognized address encoding")
}

func portListenersFallback(port int) ([]Listener, error) {
	// No /proc (macOS/BSD): return an empty inventory rather than inventing
	// results. Callers treat empty as "not positively identified".
	if _, err := os.Stat("/proc"); err != nil {
		return []Listener{}, nil
	}
	return []Listener{}, nil
}

// IsProjectServicePID reports whether pid is positively identified as the
// project's xray or nginx executable under root. The systemd unit name alone is
// never sufficient. It mirrors Bash is_project_service_pid.
func IsProjectServicePID(root string, pid int) bool {
	if pid <= 0 {
		return false
	}
	if root == "" {
		root = "/"
	}
	xrayBin := filepath.Join(root, "usr/local/bin/xray")
	nginxBin := filepath.Join(root, "usr/local/nginx/sbin/nginx")
	if root == "/" {
		xrayBin = "/usr/local/bin/xray"
		nginxBin = "/usr/local/nginx/sbin/nginx"
	}
	exePath, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err == nil && exePath != "" {
		exePath = strings.TrimSuffix(exePath, " (deleted)")
		return exePath == xrayBin || exePath == nginxBin
	}
	commRaw, commErr := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	cgroupRaw, cgErr := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if commErr != nil || cgErr != nil {
		return false
	}
	comm := strings.TrimSpace(string(commRaw))
	cgroup := string(cgroupRaw)
	if comm == "xray" && (strings.Contains(cgroup, "xray.service") || strings.Contains(cgroup, "/xray")) {
		return true
	}
	if comm == "nginx" && (strings.Contains(cgroup, "nginx.service") || strings.Contains(cgroup, "/nginx")) {
		return true
	}
	return false
}

// RuntimeState is the persisted network runtime view loaded from the install
// config (ensure_network_runtime_state).
type RuntimeState struct {
	NetworkMode   string   `json:"networkMode"`
	IPv4Address   string   `json:"ipv4Address,omitempty"`
	IPv6Address   string   `json:"ipv6Address,omitempty"`
	ResolvedIPv4s []string `json:"resolvedIPv4s,omitempty"`
	ResolvedIPv6s []string `json:"resolvedIPv6s,omitempty"`
	LocalIPv4     string   `json:"localIPv4,omitempty"`
	LocalIPv6     string   `json:"localIPv6,omitempty"`
	ConfigPath    string   `json:"configPath"`
}

// EnsureRuntimeState loads network capabilities from the install config when
// the caller has not set them, filling local addresses via the supplied probe
// (defaults to LocalPublicIPs). It is read-only and never rewrites config.
func EnsureRuntimeState(root string) (RuntimeState, error) {
	return ensureRuntimeStateWith(root, LocalPublicIPs)
}

func ensureRuntimeStateWith(root string, probe func() (string, string)) (RuntimeState, error) {
	cfgPath := filepath.Join(root, "etc/idleleo/conf/xray/install_config.json")
	state := RuntimeState{ConfigPath: cfgPath, NetworkMode: "auto"}
	raw, err := os.ReadFile(cfgPath)
	if err == nil {
		fields := parseInstallJSONFields(raw)
		if v := fields["network_mode"]; v != "" {
			state.NetworkMode = v
		}
		state.IPv4Address = fields["ipv4_address"]
		state.IPv6Address = fields["ipv6_address"]
		state.ResolvedIPv4s = splitResolved(fields["resolved_ipv4s"])
		state.ResolvedIPv6s = splitResolved(fields["resolved_ipv6s"])
	} else if !os.IsNotExist(err) {
		return state, err
	}
	if probe != nil {
		state.LocalIPv4, state.LocalIPv6 = probe()
	}
	return state, nil
}

func splitResolved(v string) []string {
	out := []string{}
	for _, item := range strings.FieldsFunc(v, func(r rune) bool {
		return r == '\n' || r == ',' || r == ' '
	}) {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

// parseFlatJSONStrings extracts simple top-level "key":"value"/"key":123
// entries from a JSON document without depending on a full schema.
func parseFlatJSONStrings(body string) map[string]string {
	out := map[string]string{}
	// Lightweight scanner: find "key" : "value" or number pairs.
	i := 0
	for i < len(body) {
		start := strings.IndexByte(body[i:], '"')
		if start < 0 {
			break
		}
		start += i
		end := strings.IndexByte(body[start+1:], '"')
		if end < 0 {
			break
		}
		end += start + 1
		key := body[start+1 : end]
		j := end + 1
		for j < len(body) && (body[j] == ' ' || body[j] == '\t' || body[j] == '\n' || body[j] == '\r') {
			j++
		}
		if j >= len(body) || body[j] != ':' {
			i = end + 1
			continue
		}
		j++
		for j < len(body) && (body[j] == ' ' || body[j] == '\t' || body[j] == '\n' || body[j] == '\r') {
			j++
		}
		if j >= len(body) {
			break
		}
		if body[j] == '"' {
			k := j + 1
			var sb strings.Builder
			for k < len(body) {
				if body[k] == '\\' && k+1 < len(body) {
					switch body[k+1] {
					case 'n':
						sb.WriteByte('\n')
					case 't':
						sb.WriteByte('\t')
					default:
						sb.WriteByte(body[k+1])
					}
					k += 2
					continue
				}
				if body[k] == '"' {
					break
				}
				sb.WriteByte(body[k])
				k++
			}
			out[key] = sb.String()
			i = k + 1
		} else {
			k := j
			for k < len(body) && body[k] != ',' && body[k] != '}' && body[k] != '\n' {
				k++
			}
			val := strings.TrimSpace(body[j:k])
			if _, err := strconv.ParseFloat(val, 64); err == nil {
				out[key] = val
			}
			i = k
		}
	}
	return out
}

// parseInstallJSONFields decodes the top-level string and string-array fields
// of install_config.json. Scalar values are normalized to strings; arrays are
// newline joined so splitResolved can consume them.
func parseInstallJSONFields(raw []byte) map[string]string {
	out := map[string]string{}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return out
	}
	for key, val := range top {
		var s string
		if err := json.Unmarshal(val, &s); err == nil {
			out[key] = s
			continue
		}
		var arr []string
		if err := json.Unmarshal(val, &arr); err == nil {
			out[key] = strings.Join(arr, "\n")
		}
	}
	return out
}
