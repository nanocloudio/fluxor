#!/bin/bash
# Create the identities a node started as root runs under, and give the
# provider user the workload provider's id range (run as root, once per host
# or after the range changes; `make node-users` calls it with the range).
#
#   tools/node-users.sh <first-id> <count> [range-user]
#
# Users: `fluxor` (the runtime drops to it once its spawner is up),
# `fluxor-provider` (host providers; its subuids and subgids are the workload
# provider's default id range) and `fluxor-secret` (secret holders). None
# logs in. A user that exists is left as it is.
#
# Range: `fluxor-provider`'s rows in /etc/subuid and /etc/subgid are made
# exactly `fluxor-provider:<first-id>:<count>`. Equal already: nothing is
# touched. Any other row of that user (an earlier, narrower range, or
# several) is deleted and the computed one added, so a host never keeps a
# range the provider no longer derives its slices from.
#
# `range-user` (default `fluxor-provider`) names the user the range is given
# to; naming another creates none of the three users and syncs only that
# user's rows (how a throwaway user exercises it).
set -euo pipefail

first=${1:?first id}
count=${2:?id count}
provider=${3:-fluxor-provider}
last=$((first + count - 1))

if [[ $provider == fluxor-provider ]]; then
    for u in fluxor fluxor-provider fluxor-secret; do
        id -u "$u" >/dev/null 2>&1 || useradd --system --user-group --no-create-home \
            --home-dir /var/lib/fluxor --shell /usr/sbin/nologin "$u"
    done
fi

# One id file (/etc/subuid or /etc/subgid) brought to the single wanted row.
sync_range() {
    local file=$1 del=$2 add=$3
    local want="$provider:$first:$count"
    local rows
    rows=$(grep "^$provider:" "$file" 2>/dev/null || true)
    if [[ $rows == "$want" ]]; then
        return 0
    fi
    local row start n
    while IFS= read -r row; do
        [[ -z $row ]] && continue
        IFS=: read -r _ start n <<<"$row"
        usermod "$del" "$start-$((start + n - 1))" "$provider"
    done <<<"$rows"
    usermod "$add" "$first-$last" "$provider"
}

sync_range /etc/subuid --del-subuids --add-subuids
sync_range /etc/subgid --del-subgids --add-subgids
