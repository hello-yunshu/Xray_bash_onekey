set +u
ok_rc=0
# The baseline exists to compare generated files, not to manage the live
# systemd unit. Bash calls `systemctl daemon-reload/enable/restart fail2ban`
# after writing its files; running that for real would launch a daemon (with
# Restart=on-failure from the drop-in) while the fixture is copying/restoring
# /etc/fail2ban, and the restart race leaves the next step talking to a
# half-started server. Read-only probes (is-active/is-enabled) stay real so
# the SSH branch is decided by the same environment as Go.
systemctl() {
  case " $* " in
    *" is-active "*|*" is-enabled "*) command systemctl "$@"; return $? ;;
    *) printf 'stub systemctl %s\n' "$*"; return 0 ;;
  esac
}
mkdir -p /usr/local/nginx/sbin /usr/local/nginx/logs
: > /usr/local/nginx/sbin/nginx
chmod +x /usr/local/nginx/sbin/nginx
for f in access.log error.log sni_error.log tls_error.log; do
  : > "/usr/local/nginx/logs/$f"
done
export tls_mode=Reality
export reality_add_nginx=on
export nginx_dir=/usr/local/nginx
OK=""; Error=""; Warning=""; Font=""; Green=""; GreenBG=""; Red=""; YellowBG=""
Info=""; RedBG=""
log_echo() { printf 'LOG %s\n' "$*"; }
judge() { return 0; }
gettext() { printf '%s' "$*"; }
# shellcheck disable=SC1090
source "$1/scripts/fail2ban_manager.sh"
printf 'y\ny\n' | mf_configure_fail2ban
echo "bash_rc=$?"
