package container

import (
	"os"
	"strings"
	"testing"
)

func TestDockerAssetsUseGoSupervisorWithCompatibilityShim(t *testing.T) {
	dockerfile, err := os.ReadFile("../../docker/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	entrypoint, err := os.ReadFile("../../docker/docker-entrypoint.sh")
	if err != nil {
		t.Fatal(err)
	}
	df := string(dockerfile)
	for _, forbidden := range []string{"COPY install.sh", "COPY scripts/auto_update.sh", "COPY scripts/fail2ban_manager.sh", "COPY scripts/file_manager.sh", "COPY scripts/traffic_blocker.sh", "COPY scripts/ssl_update.sh", "COPY scripts/geo_update.sh", "i18n/languages/", "ln -sf /etc/idleleo/install.sh /usr/bin/idleleo", "/etc/idleleo/scripts/"} {
		if strings.Contains(df, forbidden) {
			t.Fatalf("Dockerfile still ships legacy Bash component %q", forbidden)
		}
	}
	for _, required := range []string{"COPY --from=gobuild /out/idleleo /opt/idleleo/bin/idleleo", "COPY docker/fake-systemctl /usr/local/bin/systemctl", "chmod +x /usr/local/bin/systemctl"} {
		if !strings.Contains(df, required) {
			t.Fatalf("Dockerfile must keep Go entry and F24 compatibility contract %q", required)
		}
	}
	ep := string(entrypoint)
	for _, forbidden := range []string{"_watchdog", "install.sh"} {
		if strings.Contains(ep, forbidden) {
			t.Fatalf("entrypoint still contains legacy shell watchdog path %q", forbidden)
		}
	}
	for _, required := range []string{"container supervise --container", "_go_container", "container up --container", "container down --container", "_start_services", "_stop_services"} {
		if !strings.Contains(ep, required) {
			t.Fatalf("entrypoint missing %q", required)
		}
	}
}
