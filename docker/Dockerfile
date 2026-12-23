FROM golang:1.27.4 AS gobuild

# VERSION is injected into cli.Version at build time. Without it the binary
# falls back to the development placeholder (0.2.0-phase04), so a published
# image must never ship that string.
ARG VERSION=0.3.0-rc.2

WORKDIR /src
COPY go.mod go.sum ./
COPY vendor ./vendor
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -mod=vendor -trimpath \
    -ldflags "-s -w -X github.com/hello-yunshu/Xray_bash_onekey/internal/cli.Version=${VERSION}" \
    -o /out/idleleo ./cmd/idleleo \
 && CGO_ENABLED=0 go build -mod=vendor -trimpath \
    -ldflags "-s -w -X github.com/hello-yunshu/Xray_bash_onekey/internal/cli.Version=${VERSION}" \
    -o /out/idleleo-recover ./cmd/idleleo-recover

FROM debian:bookworm-20261218-slim

LABEL org.opencontainers.image.title="idleleo" \
      org.opencontainers.image.description="Xray management image with a systemd-free Go container entry"

ARG XRAY_VERSION
ARG NGINX_BUILD_VERSION
ARG XRAY_INSTALLER_REF
ARG XRAY_INSTALLER_SHA256

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    bc \
    ca-certificates \
    cron \
    curl \
    dbus \
    fail2ban \
    gettext \
    git \
    gnupg \
    gzip \
    iptables \
    iptables-persistent \
    jq \
    lsof \
    netcat-openbsd \
    openssl \
    procps \
    psmisc \
    python3 \
    qrencode \
    socat \
    sysvinit-utils \
    unzip \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd -f nogroup && \
    id nobody >/dev/null 2>&1 || useradd -g nogroup -s /usr/sbin/nologin nobody

# Ed25519 trust anchor and the fail-closed manifest verifier, reused unchanged
# from the host release path so the Docker build cannot trust an unsigned or
# tampered Nginx manifest. They are removed after the Nginx artifact stage.
COPY internal/release/signature.go /tmp/idleleo-signature.go
COPY scripts/preflight_manifest_signature.sh /tmp/idleleo-preflight-manifest.sh

RUN VERSIONS_JSON=$(curl -fsSL --connect-timeout 10 --retry 2 --retry-delay 1 \
    https://cdn.jsdelivr.net/gh/hello-yunshu/Xray_bash_onekey_api@main/xray_shell_versions.json) && \
    XRAY_VERSION=${XRAY_VERSION:-$(echo "$VERSIONS_JSON" | jq -r '.xray_online_version')} && \
    NGINX_BUILD_VERSION=${NGINX_BUILD_VERSION:-$(echo "$VERSIONS_JSON" | jq -r '.nginx_build_online_version')} && \
    XRAY_INSTALLER_REF=${XRAY_INSTALLER_REF:-$(echo "$VERSIONS_JSON" | jq -r '.xray_installer_ref')} && \
    XRAY_INSTALLER_SHA256=${XRAY_INSTALLER_SHA256:-$(echo "$VERSIONS_JSON" | jq -r '.xray_installer_sha256')} && \
    printf '%s' "$XRAY_INSTALLER_REF" | grep -Eq '^[0-9a-f]{40}$' && \
    printf '%s' "$XRAY_INSTALLER_SHA256" | grep -Eq '^[0-9a-f]{64}$' && \
    echo "XRAY_VERSION=${XRAY_VERSION}" >> /etc/idleleo_build_versions && \
    echo "NGINX_BUILD_VERSION=${NGINX_BUILD_VERSION}" >> /etc/idleleo_build_versions && \
    echo "XRAY_INSTALLER_REF=${XRAY_INSTALLER_REF}" >> /etc/idleleo_build_versions && \
    echo "XRAY_INSTALLER_SHA256=${XRAY_INSTALLER_SHA256}" >> /etc/idleleo_build_versions

RUN . /etc/idleleo_build_versions && \
    temp_dir=$(mktemp -d) && cd "$temp_dir" && \
    base_url="https://github.com/hello-yunshu/Xray_bash_onekey_Nginx/releases/download/v${NGINX_BUILD_VERSION}" && \
    case "$(dpkg --print-architecture)" in \
      amd64) nginx_arch="x86"; nginx_filename="xray-nginx-custom-x86.tar.gz" ;; \
      arm64) nginx_arch="arm"; nginx_filename="xray-nginx-custom-arm.tar.gz" ;; \
      *) echo "Unsupported architecture: $(dpkg --print-architecture)" && exit 1 ;; \
    esac && \
    if curl -fL -o release-manifest.json "$base_url/release-manifest.json"; then \
      bash /tmp/idleleo-preflight-manifest.sh release-manifest.json /tmp/idleleo-signature.go && \
      manifest_filename="$(jq -r --arg arch "$nginx_arch" '.assets[]? | select(.arch == $arch) | .filename // empty' release-manifest.json | head -n 1)" && \
      manifest_sha256="$(jq -r --arg arch "$nginx_arch" '.assets[]? | select(.arch == $arch) | .sha256 // empty' release-manifest.json | head -n 1)" && \
      if [ -n "$manifest_filename" ]; then nginx_filename="$manifest_filename"; fi; \
    fi && \
    curl -fL -o "$nginx_filename" "$base_url/$nginx_filename" && \
    if [ -n "$manifest_sha256" ] && [ "$manifest_sha256" != "null" ]; then echo "$manifest_sha256  $nginx_filename" | sha256sum -c -; fi && \
    tar -xzf "$nginx_filename" && \
    mv ./nginx /usr/local/nginx && \
    cd / && rm -rf "$temp_dir" /tmp/idleleo-preflight-manifest.sh /tmp/idleleo-signature.go

COPY docker/fake-systemctl /usr/local/bin/systemctl
RUN chmod +x /usr/local/bin/systemctl

# Go 容器入口：/usr/bin/idleleo 仍是 Bash 菜单，这两个路径互不覆盖。
COPY --from=gobuild /out/idleleo /opt/idleleo/bin/idleleo
COPY --from=gobuild /out/idleleo-recover /opt/idleleo/recovery/idleleo-recover
RUN chmod 0755 /opt/idleleo/bin/idleleo /opt/idleleo/recovery/idleleo-recover

# BuildKit 的 RUN 环境没有运行时容器自带的 /.dockerenv；提前创建标记并提供
# fake-systemctl，让 Xray 官方安装器按其 Docker 分支安装服务文件。
RUN touch /.dockerenv && \
    . /etc/idleleo_build_versions && \
    curl -fL -o /tmp/xray-install-release.sh "https://raw.githubusercontent.com/XTLS/Xray-install/${XRAY_INSTALLER_REF}/install-release.sh" && \
    echo "${XRAY_INSTALLER_SHA256}  /tmp/xray-install-release.sh" | sha256sum -c - && \
    bash -n /tmp/xray-install-release.sh && \
    bash /tmp/xray-install-release.sh install -f --version v${XRAY_VERSION} && \
    rm -f /tmp/xray-install-release.sh /usr/local/etc/xray/config.json

WORKDIR /etc/idleleo

COPY install.sh /etc/idleleo/install.sh
COPY scripts/auto_update.sh /etc/idleleo/scripts/auto_update.sh
COPY scripts/fail2ban_manager.sh /etc/idleleo/scripts/fail2ban_manager.sh
COPY scripts/file_manager.sh /etc/idleleo/scripts/file_manager.sh
COPY scripts/traffic_blocker.sh /etc/idleleo/scripts/traffic_blocker.sh
COPY scripts/ssl_update.sh /etc/idleleo/scripts/ssl_update.sh
COPY scripts/geo_update.sh /etc/idleleo/scripts/geo_update.sh
COPY i18n/languages/ /etc/idleleo/languages/

RUN ln -sf /etc/idleleo/install.sh /usr/bin/idleleo && \
    ln -sf /etc/idleleo/conf/xray/config.json /usr/local/etc/xray/config.json && \
    chmod +x /etc/idleleo/install.sh /etc/idleleo/scripts/auto_update.sh \
    /etc/idleleo/scripts/fail2ban_manager.sh \
    /etc/idleleo/scripts/file_manager.sh /etc/idleleo/scripts/traffic_blocker.sh \
    /etc/idleleo/scripts/ssl_update.sh /etc/idleleo/scripts/geo_update.sh && \
    mkdir -p /etc/idleleo/conf/xray /etc/idleleo/conf/nginx \
    /etc/idleleo/cert /etc/idleleo/info /etc/idleleo/logs \
    /etc/idleleo/tmp /etc/idleleo/share/xray /etc/idleleo/scripts \
    /etc/idleleo/v1 /etc/idleleo/acme /etc/idleleo/alerts \
    /etc/idleleo/schedule /etc/idleleo/backup /var/lib/idleleo \
    /var/log/xray /root/.acme.sh && \
    if [ -d /usr/local/share/xray ] && [ ! -L /usr/local/share/xray ]; then \
        cp -a /usr/local/share/xray/. /etc/idleleo/share/xray/ && \
        rm -rf /usr/local/share/xray; \
    fi && \
    ln -sfn /etc/idleleo/share/xray /usr/local/share/xray

RUN mkdir -p /etc/systemd/system && \
    printf '[Unit]\nDescription=Xray Service\n[Service]\nType=simple\nExecStart=/usr/local/bin/xray run -config /usr/local/etc/xray/config.json\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/xray.service && \
    printf '[Unit]\nDescription=NGINX HTTP and reverse proxy server\n[Service]\nType=forking\nPIDFile=/usr/local/nginx/logs/nginx.pid\nExecStart=/usr/local/nginx/sbin/nginx\nExecReload=/usr/local/nginx/sbin/nginx -s reload\nExecStop=/bin/kill -s QUIT \\$MAINPID\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/nginx.service && \
    echo '* soft nofile 65536' >> /etc/security/limits.conf && \
    echo '* hard nofile 65536' >> /etc/security/limits.conf

COPY docker/docker-entrypoint.sh /docker-entrypoint.sh
RUN chmod +x /docker-entrypoint.sh

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD test ! -f /etc/idleleo/conf/xray/config.json || pgrep -f "/usr/local/bin/xray" > /dev/null 2>&1 || exit 1

EXPOSE 443 80

VOLUME ["/etc/idleleo/conf", "/etc/idleleo/cert", "/etc/idleleo/info", "/etc/idleleo/v1", "/etc/idleleo/acme", "/etc/idleleo/alerts", "/etc/idleleo/schedule", "/etc/idleleo/backup", "/var/lib/idleleo", "/var/log/xray", "/root/.acme.sh"]

ENTRYPOINT ["/docker-entrypoint.sh"]
CMD ["idleleo"]
