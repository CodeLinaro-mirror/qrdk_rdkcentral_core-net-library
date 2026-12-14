#!/bin/sh
set -eu

probe=${1:?missing table-name probe}

unshare -m /bin/sh -eu -c '
    mount -t tmpfs tmpfs /tmp
    mkdir -p /tmp/cnl-iproute2
    printf "100 high004\n" >/tmp/cnl-iproute2/rt_tables
    mount --bind /tmp/cnl-iproute2/rt_tables /etc/iproute2/rt_tables
    "$1"
' -- "$probe"
