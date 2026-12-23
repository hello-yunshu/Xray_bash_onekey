#!/bin/sh
# Go-native container entrypoint: no Bash manager, no shell watchdog and no
# fake systemctl. The Go supervisor owns start, liveness convergence and
# graceful stop (SIGTERM/SIGINT).
set -eu
GO_IDLELEO="/opt/idleleo/bin/idleleo"
case "${1:-idleleo}" in
    idleleo|start|supervise)
        exec "$GO_IDLELEO" container supervise --container
        ;;
    shell|bash)
        exec /bin/sh
        ;;
    *)
        exec "$@"
        ;;
esac
