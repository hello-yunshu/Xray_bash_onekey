package deploy

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// SystemInfo is the host capability inventory checked before installation
// (mirrors Bash validate_supported_system/check_system).
type SystemInfo struct {
	ID              string `json:"id"`
	VersionID       string `json:"versionId"`
	VersionCodename string `json:"versionCodename,omitempty"`
	Family          string `json:"family"` // debian|ubuntu|rpm|unknown
	Major           int    `json:"major"`
	Kernel          string `json:"kernel"`
	Arch            string `json:"arch"`
	Supported       bool   `json:"supported"`
	SupportedArch   bool   `json:"supportedArch"`
	Reason          string `json:"reason,omitempty"`
}

func readOSRelease(root string) map[string]string {
	out := map[string]string{}
	p := filepath.Join(root, "etc/os-release")
	f, err := os.Open(p)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		val = strings.Trim(val, `"'`)
		out[strings.TrimSpace(key)] = val
	}
	return out
}

func kernelRelease(root string) string {
	p := filepath.Join(root, "proc/sys/kernel/osrelease")
	if b, err := os.ReadFile(p); err == nil {
		if v := strings.TrimSpace(string(b)); v != "" {
			return v
		}
	}
	return runtime.GOOS
}

func normalizeArch(arch string) string {
	switch strings.ToLower(strings.TrimSpace(arch)) {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	case "armv7l", "armv7", "armhf":
		return "armv7"
	default:
		return strings.ToLower(strings.TrimSpace(arch))
	}
}

// DetectSystem inspects root/etc/os-release plus kernel and arch. It never
// installs packages or writes anything.
func DetectSystem(root string) SystemInfo {
	if root == "" {
		root = "/"
	}
	fields := readOSRelease(root)
	info := SystemInfo{
		ID:              strings.ToLower(fields["ID"]),
		VersionID:       fields["VERSION_ID"],
		VersionCodename: fields["VERSION_CODENAME"],
		Kernel:          kernelRelease(root),
		Arch:            normalizeArch(runtime.GOARCH),
	}
	if info.Arch == "" {
		info.Arch = "unknown"
	}
	if iv := fields["VERSION_ID"]; iv != "" {
		if major, _, ok := strings.Cut(iv, "."); ok {
			info.Major, _ = strconv.Atoi(major)
		} else {
			info.Major, _ = strconv.Atoi(iv)
		}
	}
	switch info.ID {
	case "debian":
		info.Family = "debian"
		info.Supported = info.Major >= 12
	case "ubuntu":
		info.Family = "ubuntu"
		info.Supported = info.Major >= 24
	case "centos", "rocky", "almalinux":
		info.Family = "rpm"
		info.Supported = info.Major >= 10
	default:
		info.Family = "unknown"
		info.Supported = false
	}
	info.SupportedArch = info.Arch == "amd64" || info.Arch == "arm64" || info.Arch == "armv7"
	if !info.Supported {
		info.Reason = fmt.Sprintf("unsupported_system: %s %s", fallback(info.ID, "unknown"), fallback(info.VersionID, "unknown"))
	} else if !info.SupportedArch {
		info.Reason = "unsupported_arch: " + info.Arch
	}
	return info
}

func fallback(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// ValidateSystem fails closed when the distribution or architecture is not on
// the supported list. It matches Bash validate_supported_system semantics.
func ValidateSystem(root string) (SystemInfo, error) {
	info := DetectSystem(root)
	if !info.Supported || !info.SupportedArch {
		return info, fmt.Errorf("%s", info.Reason)
	}
	return info, nil
}
