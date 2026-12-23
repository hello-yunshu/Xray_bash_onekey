package container

import (
	"os"
	"strings"
	"testing"
)

func TestDockerAssetsShipGoOnlyEntryWithoutLegacyBashWatchdog(t *testing.T) {
	dockerfile, err := os.ReadFile("../../docker/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	entrypoint, err := os.ReadFile("../../docker/docker-entrypoint.sh")
	if err != nil {
		t.Fatal(err)
	}
	df := string(dockerfile)
	for _, forbidden := range []string{"COPY docker/fake-systemctl", "COPY install.sh", "COPY scripts/auto_update.sh", "COPY scripts/fail2ban_manager.sh", "COPY scripts/file_manager.sh", "COPY scripts/traffic_blocker.sh", "COPY scripts/ssl_update.sh", "COPY scripts/geo_update.sh", "i18n/languages/", "ln -sf /etc/idleleo/install.sh /usr/bin/idleleo", "/etc/idleleo/scripts/"} {
		if strings.Contains(df, forbidden) {
			t.Fatalf("Dockerfile still ships legacy Bash component %q", forbidden)
		}
	}
	if !strings.Contains(df, "rm -f /tmp/xray-install-release.sh /usr/local/bin/systemctl") {
		t.Fatal("Dockerfile must delete the build-time systemctl shim from the final image")
	}
	ep := string(entrypoint)
	for _, forbidden := range []string{"_watchdog", "install.sh", "/bin/bash", "fake-systemctl"} {
		if strings.Contains(ep, forbidden) {
			t.Fatalf("entrypoint still contains legacy shell path %q", forbidden)
		}
	}
	if !strings.Contains(ep, "container supervise --container") {
		t.Fatal("entrypoint must exec the Go-native container supervisor")
	}
}
