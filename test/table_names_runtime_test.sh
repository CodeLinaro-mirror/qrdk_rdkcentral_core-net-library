#!/bin/sh
set -eu

probe=${1:?missing table-name probe}

unshare -m -n /bin/sh -eu -c '
    mkdir -p /tmp/cnl-iproute2
    mount -t tmpfs tmpfs /tmp/cnl-iproute2
    mount -t tmpfs tmpfs /etc/iproute2
    ip link set lo up
    printf "100 high004\n" >/etc/iproute2/rt_tables

    pid=
    cleanup()
    {
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill "$pid"
            wait "$pid" 2>/dev/null || true
        fi
    }
    trap cleanup EXIT HUP INT TERM

    wait_for_phase()
    {
        marker=$1
        attempts=0
        while [ ! -e "$marker" ]; do
            if ! kill -0 "$pid" 2>/dev/null; then
                set +e
                wait "$pid"
                status=$?
                set -e
                pid=
                echo "probe exited before $marker (status $status)" >&2
                exit 1
            fi
            attempts=$((attempts + 1))
            if [ "$attempts" -ge 1000 ]; then
                echo "timed out waiting for $marker" >&2
                exit 1
            fi
            sleep 0.01
        done
    }

    "$1" &
    pid=$!
    wait_for_phase /tmp/cnl-iproute2/mapped-checked
    rm -f /etc/iproute2/rt_tables
    touch /tmp/cnl-iproute2/remove-file
    wait_for_phase /tmp/cnl-iproute2/missing-checked
    printf "200 high004\n101 late004\n254 MAIN\n252 COMPAT\n" \
        >/etc/iproute2/rt_tables
    touch /tmp/cnl-iproute2/recreate-file
    wait "$pid"
    pid=
' -- "$probe"
