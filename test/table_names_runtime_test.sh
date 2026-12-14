#!/bin/sh
set -eu

probe=${1:?missing table-name probe}

unshare -m /bin/sh -eu -c '
    mkdir -p /tmp/cnl-iproute2
    mount -t tmpfs tmpfs /etc/iproute2
    printf "100 high004\n" >/etc/iproute2/rt_tables
    "$1" &
    pid=$!
    while ! test -e /tmp/cnl-iproute2/mapped-checked; do sleep 0.01; done
    rm -f /etc/iproute2/rt_tables
    touch /tmp/cnl-iproute2/remove-file
    while ! test -e /tmp/cnl-iproute2/missing-checked; do sleep 0.01; done
    printf "200 high004\n101 late004\n254 MAIN\n252 COMPAT\n" \
        >/etc/iproute2/rt_tables
    touch /tmp/cnl-iproute2/recreate-file
    wait "$pid"
' -- "$probe"
