#!/bin/sh
set -eu

cli=${1:?missing corenetlib_api path}
interposer=${2:?missing neighbour fault interposer}

unshare -m -n /bin/sh -eu -c '
    mkdir -p /rdklogs
    mount -t tmpfs tmpfs /rdklogs
    mkdir -p /rdklogs/logs
    ip link set lo up
    ip link add h006if0 type dummy
    ip link set h006if0 up
    ip address add 192.0.2.1/32 dev h006if0
    ip neighbour add 192.0.2.2 lladdr 02:00:00:00:00:02 \
        nud reachable dev h006if0
    ip neighbour add 192.0.2.3 lladdr 02:00:00:00:00:03 \
        nud reachable dev h006if0

    for fault in neigh_cache neigh_object link_cache local_copy mac_copy \
                 ifname_copy second_entry_copy; do
        set +e
        CNL_NEIGHBOUR_FAULT=$fault LD_PRELOAD=$2 "$1" neighbour_get_list \
                >/rdklogs/neighbour-fault.out 2>&1
        status=$?
        set -e
        if [ "$status" -ne 255 ]; then
            echo "FAIL: neighbour_get_list returned $status for $fault" >&2
            cat /rdklogs/neighbour-fault.out >&2
            exit 1
        fi
    done
    "$1" neighbour_get_list >/rdklogs/neighbour-success.out 2>&1
    echo "NEIGHBOUR_FAILURE_RUNTIME:0"
' -- "$cli" "$interposer"
