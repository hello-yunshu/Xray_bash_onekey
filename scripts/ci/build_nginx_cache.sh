#!/usr/bin/env bash
# Build the offline Nginx artifact cache layout used by the Go installer.
# Usage: build_nginx_cache.sh <cache-dir> <nginx-binary>
set -euo pipefail

cache=${1:?usage: build_nginx_cache.sh <cache-dir> <nginx-binary>}
nginx_bin=${2:?usage: build_nginx_cache.sh <cache-dir> <nginx-binary>}
[ -x "$nginx_bin" ] || { echo "missing nginx binary: $nginx_bin" >&2; exit 2; }

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$cache" "$stage/nginx/sbin" "$stage/nginx/conf" "$stage/nginx/logs"
cp "$nginx_bin" "$stage/nginx/sbin/nginx"

module_line=""
if "$nginx_bin" -V 2>&1 | grep -q -- '--with-stream=dynamic'; then
    module=""
    for candidate in \
        /usr/lib/nginx/modules/ngx_stream_module.so \
        /usr/lib64/nginx/modules/ngx_stream_module.so \
        /usr/share/nginx/modules/ngx_stream_module.so; do
        if [ -f "$candidate" ]; then module="$candidate"; break; fi
    done
    if [ -z "$module" ]; then
        echo "nginx has dynamic stream module but ngx_stream_module.so was not found" >&2
        exit 2
    fi
    module_line="load_module $module;"
fi

cat > "$stage/nginx/conf/nginx.conf" <<EOF
${module_line}
pid /usr/local/nginx/logs/nginx.pid;
error_log /usr/local/nginx/logs/error.log;
worker_processes 1;
events { worker_connections 128; }
http {
    access_log /usr/local/nginx/logs/access.log;
    server {
        listen 127.0.0.1:18099;
        server_name _;
        error_page 504 /504;
        location = /504 { return 504; }
    }
}
EOF

tar -C "$stage" -czf "$cache/xray-nginx-custom-x86.tar.gz" nginx
python3 - "$cache" "$stage/nginx/sbin/nginx" <<'PY'
import hashlib, json, os, sys
base, binp = sys.argv[1], sys.argv[2]
tarp = os.path.join(base, "xray-nginx-custom-x86.tar.gz")
data = open(tarp, "rb").read()
binb = open(binp, "rb").read()
sha = lambda b: hashlib.sha256(b).hexdigest()
vers = {"nginx_build": "2026.10.15.7679", "nginx": "1.26.3", "openssl": "", "jemalloc": "", "pcre2": "", "zlib": ""}
m = {"schema_version": 1, "tag": "v2026.10.15.7679", "generated_at": "2026-12-20T00:00:00Z", "versions": vers,
     "assets": [{"arch": "x86", "filename": "xray-nginx-custom-x86.tar.gz", "sha256": sha(data), "size_bytes": len(data),
                 "binary_sha256": sha(binb), "link_mode": "glibc", "versions": vers}]}
open(os.path.join(base, "versions.json"), "w").write(json.dumps({"nginx_build_online_version": "2026.10.15.7679"}))
open(os.path.join(base, "release-manifest.json"), "w").write(json.dumps(m))
PY
echo "nginx cache ready: $cache"
