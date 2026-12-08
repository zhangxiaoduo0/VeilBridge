#!/bin/sh
set -eu
umask 077
[ "$(/usr/bin/id -u)" != 0 ]
ulimit -c 0
ulimit -f 64
ulimit -t 5
exec /usr/bin/env -i /usr/bin/timeout --kill-after=2s 12s \
    /usr/bin/bwrap --unshare-all --unshare-user --disable-userns --die-with-parent --new-session \
    --clearenv --setenv LC_ALL C --setenv PATH /usr/bin:/bin \
    --ro-bind /usr/bin /usr/bin --ro-bind /usr/lib /usr/lib \
    --ro-bind-try /usr/lib64 /usr/lib64 \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
    --ro-bind /etc/os-release /etc/os-release --dev /dev \
    --tmpfs /tmp --remount-ro / --chdir /tmp -- /bin/sh -eu -c '
    awk -F= '\''
        $1 == "ID" || $1 == "VERSION_ID" {
            field = substr($0, index($0, "=") + 1)
            sub(/^"/, "", field)
            sub(/"$/, "", field)
            if (length(field) <= 64 && field ~ /^[a-zA-Z0-9._-]+$/) {
                if ($1 == "ID" && field ~ /^[a-z0-9._-]+$/) id = field
                if ($1 == "VERSION_ID") version = field
            }
        }
        END {
            if (id == "") exit 1
            printf "{\"version\":1,\"id\":\"%s\",\"version_id\":\"%s\"}\n", id, version
        }
    '\'' /etc/os-release > report.json
    cat report.json
' </dev/null
