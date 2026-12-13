#!/bin/dash
#
# sing-box configuration monitor (node side), metering edition.
#
# Started as a VERBATIM copy of the template the provisioner installs at
# /usr/local/bin/sing-monitor.sh (server.rs, install_monitor_script, v1.8.13),
# so a node provisioned by the API and a node upgraded in place by this repo's
# node-daily-maintenance.sh run the same script.
# [v3 2026-09-05] The `harvest` entry point in main() used to be the one
# repo-only addition; the provisioner's template now carries the identical
# lines.
# [v5 2026-12-14 hot-users] This copy is now AHEAD of the provisioner's
# template: everything marked [hot-users] below exists only here. A freshly
# provisioned node gets the older template and is brought to this edition by
# node-daily-maintenance.sh (Job 6) on its first maintenance run. The
# provisioner's template should be re-copied from this file when convenient.
#
# Why the entry point: Job 4 must harvest the in-memory per-user counters
# right before its daily `apt-get install sing-box` (the package postinst
# restarts the service and zeroes them). `sing-monitor.sh harvest` does only
# that, under the monitor's own lock, so pending.json is never written by two
# processes at once. (A pre-v1.8.13 monitor given the same argument is
# harmless: it ignores $1 and runs a normal heartbeat cycle.)
#
# The %PLACEHOLDER% values are substituted at install time. Job 4 copies them
# out of the previously installed script (hydra rendered them from its own
# settings), so nothing here hard-codes an API host.

API_SERVER="%API_SERVER%"
CONFIG_PATH="%CONFIG_PATH%"
USERS_PATH="%USERS_PATH%"
SCHEME_PATH="%SCHEME_PATH%"
TEMP_USERS="%TEMP_USERS%"
TEMP_SCHEME="%TEMP_SCHEME%"
LOCK_FILE="%LOCK_FILE%"
CONFIG_BACKUP="${CONFIG_PATH}.backup"
USERS_BACKUP="${USERS_PATH}.backup"
SCHEME_BACKUP="${SCHEME_PATH}.backup"
CONFIG_NEW="${CONFIG_PATH}.new"

log_message() {
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$1"
}

cleanup_lock() {
    rm -f "$LOCK_FILE"
}

# [added v1.8.13 2026-09-06] Per-user traffic metering (hydra account_usage).
# The node harvests sing-box's per-user counters through the v2ray_api stats
# service (QueryStats with reset) using a small gRPC client shipped by the
# fleet maintenance script (node-daily-maintenance.sh) as STATS_BIN, merges the deltas into
# PENDING_PATH (at-least-once: cleared only after the API acknowledged them),
# and rides them along on the existing /users heartbeat body as
# {"users":{"<uuid>":{"up":N,"down":N}},"batch_seq":N}. Everything here is
# fail-open: no STATS_BIN, no experimental.v2ray_api section in the config,
# or any error -> no users field -> the heartbeat is byte-identical to before.
# This template NEVER adds the experimental section itself: the official
# sing-box package is built without with_v2ray_api and refuses such a config
# at `check`, which would freeze the user list. The maintenance script adds the section only
# after it has installed and verified a binary that carries the tag.
STATS_BIN="/usr/local/bin/sing-stats"
PENDING_DIR="/var/lib/sing-monitor"
PENDING_PATH="${PENDING_DIR}/pending.json"
PENDING_TMP="${PENDING_DIR}/pending.tmp.json"

ensure_pending() {
    [ -d "$PENDING_DIR" ] || sudo mkdir -p "$PENDING_DIR" || return 1
    if ! jq -e 'type == "object"' "$PENDING_PATH" >/dev/null 2>&1; then
        # seq starts at the epoch second so a lost/fresh pending file can never
        # restart below a seq hydra has already seen (it bumps <= once per 10s).
        printf '{"seq":%s,"users":{}}' "$(date +%s)" | sudo tee "$PENDING_PATH" > /dev/null || return 1
    fi
}

harvest_stats() {
    [ -x "$STATS_BIN" ] || return 0
    LISTEN=$(jq -r '.experimental.v2ray_api.listen // empty' "$CONFIG_PATH" 2>/dev/null)
    [ -n "$LISTEN" ] || return 0
    DELTA=$("$STATS_BIN" -listen "$LISTEN" -reset 2>/dev/null) || return 0
    printf '%s' "$DELTA" | jq -e 'type == "object"' >/dev/null 2>&1 || return 0
    ensure_pending || return 0
    MERGED=$(jq --argjson d "$DELTA" '.users = (reduce ($d | to_entries[]) as $e ((.users // {}); .[$e.key] = {up: ((.[$e.key].up // 0) + ($e.value.up // 0)), down: ((.[$e.key].down // 0) + ($e.value.down // 0))}))' "$PENDING_PATH" 2>/dev/null) || return 0
    [ -n "$MERGED" ] || return 0
    printf '%s' "$MERGED" | sudo tee "$PENDING_TMP" > /dev/null || return 0
    sudo mv "$PENDING_TMP" "$PENDING_PATH" 2>/dev/null || return 0
}

pending_users() {
    jq -c '(.users // {}) | with_entries(select(((.value.up // 0) > 0) or ((.value.down // 0) > 0)))' "$PENDING_PATH" 2>/dev/null || printf '{}'
}

pending_seq() {
    jq -r '.seq // 0' "$PENDING_PATH" 2>/dev/null || printf '0'
}

ack_pending() {
    ACKED=$(jq '.users = {} | .seq = ((.seq // 0) + 1)' "$PENDING_PATH" 2>/dev/null) || return 0
    [ -n "$ACKED" ] || return 0
    printf '%s' "$ACKED" | sudo tee "$PENDING_TMP" > /dev/null || return 0
    sudo mv "$PENDING_TMP" "$PENDING_PATH" 2>/dev/null || return 0
}

# [changed v1.8.13 2026-09-06] harvests first, then sends pending user deltas
# + batch_seq in the same stats body; on a valid reply the pending batch is
# acknowledged. Old body:
#   BYTES=$(awk -F'[: ]+' '$2!="lo" && NR>2 {rx+=$3; tx+=$11} END{print rx" "tx}' /proc/net/dev 2>/dev/null || echo "0 0")
#   RX=${BYTES%% *}; TX=${BYTES##* }
#   CONNS=$(ss -H state established '( sport = :443 )' 2>/dev/null | wc -l 2>/dev/null || echo 0)
#   LOAD1=$(cut -d' ' -f1 /proc/loadavg 2>/dev/null || echo 0); NCPU=$(nproc 2>/dev/null || echo 1)
#   STATS=$(printf '{"rx":%s,"tx":%s,"conns":%s,"load1":%s,"ncpu":%s}' "${RX:-0}" "${TX:-0}" "${CONNS:-0}" "${LOAD1:-0}" "${NCPU:-1}")
#   RESPONSE=$(curl -sSX POST -H 'Content-Type: application/json' --data "$STATS" "$API_SERVER/users")
#   DECODED=$(printf '%s' "$RESPONSE" | jq -r '.data.config' | base64 -d)
#   if [ -z "$DECODED" ]; then
#       return 1
#   fi
#   if ! printf '%s' "$DECODED" | jq -e '.users | type == "array" and length > 0' >/dev/null 2>&1; then
#       return 1
#   fi
#   printf '%s' "$DECODED" > "$TEMP_USERS"
fetch_users() {
    harvest_stats
    # [v3 2026-09-06] printf "%.0f", not print. Debian's default awk is mawk
    # 1.3.4, which prints an integer above 2^31 in scientific notation
    # (2147483648 -> "2.14748e+09"). hydra parses the stats body into i64, the
    # whole body fails to deserialise, and endpoints/global/server.rs drops it
    # with .ok() -- silently, no log, heartbeat still 200. So every node's
    # rx/tx froze just under 2^31 once its uptime traffic passed ~2.1 GB, and
    # with them day_bytes/week_bytes, i.e. every node-level quota. Measured
    # 2026-09-06: 33 of 48 nodes stuck at 2,147,4xx,xxx; the three that were
    # fine had gawk installed by hand. printf "%d" is NOT a fix -- mawk clamps
    # that to 2147483647, which is worse. "%.0f" goes through the double path
    # and is exact to 2^53 (9 PB), verified on AU001 against python reading
    # the same /proc/net/dev. Was:
    #   BYTES=$(awk -F'[: ]+' '$2!="lo" && NR>2 {rx+=$3; tx+=$11} END{print rx" "tx}' /proc/net/dev 2>/dev/null || echo "0 0")
    BYTES=$(awk -F'[: ]+' '$2!="lo" && NR>2 {rx+=$3; tx+=$11} END{printf "%.0f %.0f\n", rx, tx}' /proc/net/dev 2>/dev/null || echo "0 0")
    RX=${BYTES%% *}; TX=${BYTES##* }
    CONNS=$(ss -H state established '( sport = :443 )' 2>/dev/null | wc -l 2>/dev/null || echo 0)
    LOAD1=$(cut -d' ' -f1 /proc/loadavg 2>/dev/null || echo 0); NCPU=$(nproc 2>/dev/null || echo 1)
    USERS_DELTA='{}'
    BATCH_SEQ=0
    if [ -f "$PENDING_PATH" ]; then
        USERS_DELTA=$(pending_users)
        BATCH_SEQ=$(pending_seq)
    fi
    printf '%s' "$USERS_DELTA" | jq -e 'type == "object"' >/dev/null 2>&1 || USERS_DELTA='{}'
    case "$BATCH_SEQ" in
        ''|*[!0-9]*) BATCH_SEQ=0 ;;
    esac
    STATS=$(printf '{"rx":%s,"tx":%s,"conns":%s,"load1":%s,"ncpu":%s,"users":%s,"batch_seq":%s}' "${RX:-0}" "${TX:-0}" "${CONNS:-0}" "${LOAD1:-0}" "${NCPU:-1}" "$USERS_DELTA" "$BATCH_SEQ")
    # [v1.8.19 2026-09-09] curl timeouts. Without them a TCP/TLS hang to the
    # Cloudflare edge held this oneshot for curl's 300s default, the 10s timer
    # could not fire meanwhile, and hydra reaped the node for exactly that
    # (>300s without a /users poll). Measured on DE002/003/004 (MassiveGrid
    # Frankfurt): 54-91 reaps per node per week, most gaps 301-330s. A poll
    # normally takes ~1s for ~3 KB; 30s is generous and the next tick retries.
    # Existing nodes get the same flags from node-daily-maintenance.sh
    # (job 5). Was:
    #   RESPONSE=$(curl -sSX POST -H 'Content-Type: application/json' --data "$STATS" "$API_SERVER/users")
    RESPONSE=$(curl --connect-timeout 10 --max-time 30 -sSX POST -H 'Content-Type: application/json' --data "$STATS" "$API_SERVER/users")
    DECODED=$(printf '%s' "$RESPONSE" | jq -r '.data.config' | base64 -d)
    if [ -z "$DECODED" ]; then
        return 1
    fi
    if ! printf '%s' "$DECODED" | jq -e '.users | type == "array" and length > 0' >/dev/null 2>&1; then
        return 1
    fi
    printf '%s' "$DECODED" > "$TEMP_USERS"
    # A valid reply means hydra processed the body: the batch is delivered.
    if [ "$USERS_DELTA" != "{}" ]; then
        ack_pending
    fi
}

fetch_scheme() {
    # [v1.8.19 2026-09-09] same timeouts as fetch_users. Was:
    #   RESPONSE=$(curl -sSX POST "$API_SERVER/scheme")
    RESPONSE=$(curl --connect-timeout 10 --max-time 30 -sSX POST "$API_SERVER/scheme")
    DECODED=$(printf '%s' "$RESPONSE" | jq -r '.data.config')
    if [ -z "$DECODED" ] || [ "$DECODED" = "null" ]; then
        return 1
    fi
    SCHEME_VALUE=$(printf '%s' "$DECODED" | base64 -d)
    if [ -z "$SCHEME_VALUE" ]; then
        return 1
    fi
    if ! printf '%s' "$SCHEME_VALUE" | jq -e 'type == "array" and length > 0' >/dev/null 2>&1; then
        return 1
    fi
    printf '%s' "$SCHEME_VALUE" > "$TEMP_SCHEME"
}

# [hot-users 2026-12-14] The user list in a canonical form: entries sorted, object
# keys sorted. The API returns the entries in no particular order, and a list
# that only changed its order is the same list.
users_canonical() {
    jq -cS 'if (.users | type) == "array" then .users |= sort else . end' "$1" 2>/dev/null
}

users_differ() {
    if jq -e '.inbounds[0].users == null or .inbounds[0].users == []' "$CONFIG_PATH" > /dev/null 2>&1; then
        return 0
    fi
    # [hot-users 2026-12-14] The compare used to be byte for byte, so the same
    # users in another order counted as a change and cost every connected
    # client a restart. Now: identical bytes -> same; otherwise the canonical
    # forms decide, and if either cannot be computed the answer stays
    # "different" as before. Was:
    #   ! cmp -s "$TEMP_USERS" "$USERS_PATH"
    if cmp -s "$TEMP_USERS" "$USERS_PATH"; then
        return 1
    fi
    WANT_CANON=$(users_canonical "$TEMP_USERS")
    HAVE_CANON=$(users_canonical "$USERS_PATH")
    if [ -n "$WANT_CANON" ] && [ "$WANT_CANON" = "$HAVE_CANON" ]; then
        return 1
    fi
    return 0
}

scheme_differ() {
    ! cmp -s "$TEMP_SCHEME" "$SCHEME_PATH"
}

update_config() {
    cp "$CONFIG_PATH" "$CONFIG_BACKUP"
    cp "$USERS_PATH" "$USERS_BACKUP"

    # [changed v1.8.13 2026-09-06] when (and ONLY when) the config already has
    # an experimental.v2ray_api.stats section, its `users` name list is
    # refreshed from the new inbound users in the same edit, so every member
    # is metered. A config without the section is left exactly as before
    # (never added here -- see the note at the top). Old line:
    #   NEW_CONFIG=$(jq --slurpfile users "$TEMP_USERS" '.inbounds[0].users = $users[0].users' "$CONFIG_PATH")
    NEW_CONFIG=$(jq --slurpfile users "$TEMP_USERS" '.inbounds[0].users = $users[0].users | if .experimental.v2ray_api.stats != null then .experimental.v2ray_api.stats.users = [.inbounds[0].users[] | select(.name != null) | .name] else . end' "$CONFIG_PATH")
    if [ $? -ne 0 ] || [ -z "$NEW_CONFIG" ]; then
        return 1
    fi
    if ! printf '%s' "$NEW_CONFIG" | jq -e '.inbounds[0].users | type == "array"' >/dev/null 2>&1; then
        return 1
    fi

    printf '%s' "$NEW_CONFIG" | sudo tee "$CONFIG_NEW" > /dev/null || return 1
    [ -s "$CONFIG_NEW" ] || return 1
    sudo mv "$CONFIG_NEW" "$CONFIG_PATH" || return 1
    cp "$TEMP_USERS" "$USERS_PATH"
}

update_scheme() {
    cp "$CONFIG_PATH" "$CONFIG_BACKUP"
    cp "$SCHEME_PATH" "$SCHEME_BACKUP"

    SCHEME_VALUE=$(cat "$TEMP_SCHEME")
    if [ -z "$SCHEME_VALUE" ]; then
        return 1
    fi

    NEW_CONFIG=$(jq --argjson scheme "$SCHEME_VALUE" '.inbounds[0].padding_scheme = $scheme' "$CONFIG_PATH")
    if [ $? -ne 0 ] || [ -z "$NEW_CONFIG" ]; then
        return 1
    fi
    if ! printf '%s' "$NEW_CONFIG" | jq -e '.inbounds[0]' >/dev/null 2>&1; then
        return 1
    fi

    printf '%s' "$NEW_CONFIG" | sudo tee "$CONFIG_NEW" > /dev/null || return 1
    [ -s "$CONFIG_NEW" ] || return 1
    sudo mv "$CONFIG_NEW" "$CONFIG_PATH" || return 1
    cp "$TEMP_SCHEME" "$SCHEME_PATH"
}

acme_differ() {
    WANT=$(jq -r '.acme_token // empty' "$TEMP_USERS")
    [ -n "$WANT" ] || return 1
    HAVE=$(jq -r '.inbounds[0].tls.acme.dns01_challenge.api_token // empty' "$CONFIG_PATH")
    [ "$WANT" != "$HAVE" ]
}

update_acme() {
    cp "$CONFIG_PATH" "$CONFIG_BACKUP"

    WANT=$(jq -r '.acme_token // empty' "$TEMP_USERS")
    [ -n "$WANT" ] || return 1

    NEW_CONFIG=$(jq --arg t "$WANT" '.inbounds[0].tls.acme.dns01_challenge.api_token = $t' "$CONFIG_PATH")
    if [ $? -ne 0 ] || [ -z "$NEW_CONFIG" ]; then
        return 1
    fi
    if ! printf '%s' "$NEW_CONFIG" | jq -e '.inbounds[0].tls.acme.dns01_challenge.api_token | type == "string"' >/dev/null 2>&1; then
        return 1
    fi

    printf '%s' "$NEW_CONFIG" | sudo tee "$CONFIG_NEW" > /dev/null || return 1
    [ -s "$CONFIG_NEW" ] || return 1
    sudo mv "$CONFIG_NEW" "$CONFIG_PATH" || return 1
}

validate_config() {
    sing-box check -c "$CONFIG_PATH" 2>/dev/null
}

restart_service() {
    log_message "Configuration changed. Restarting sing-box service..."
    if sudo systemctl restart sing-box; then
        log_message "Service restarted successfully"
        return 0
    else
        log_message "Failed to restart service"
        return 1
    fi
}

# [hot-users 2026-12-14] Applying a user list without restarting.
#
# A restart closes every client connection on the node. The user list changes
# many times an hour (accounts start and expire), so every connected client
# was being cut that often, for a change that concerned one other user.
#
# A sing-box built with the with_hot_users tag (installed by
# node-daily-maintenance.sh, Job 6) applies a reload in place when nothing but
# the users / padding scheme changed: no listener is closed and no session of
# a user that is still listed is touched; sessions of removed users are closed.
# It records the outcome of each reload request as one line
#     <unix time in ns> <pid> <hot|full|error>
# in the file reload.status in its working directory.
#
# The reload path is taken only when BOTH hold, otherwise the monitor restarts
# exactly as before:
#   * the installed binary prints the tag, and
#   * the RUNNING process is that installed binary (a binary swapped on disk
#     while the old one is still running shows up as "<path> (deleted)").
# This matters because a binary WITHOUT the tag answers SIGHUP with a full
# in-process reload, which is worse than a restart for connected clients.
hot_reload_supported() {
    command -v sing-box >/dev/null 2>&1 || return 1
    sing-box version 2>/dev/null | grep -q 'with_hot_users' || return 1
    HOT_PID=$(systemctl show -p MainPID --value sing-box 2>/dev/null)
    case "$HOT_PID" in
        ''|0|*[!0-9]*) return 1 ;;
    esac
    HOT_EXE=$(sudo readlink "/proc/$HOT_PID/exe" 2>/dev/null)
    [ -n "$HOT_EXE" ] || return 1
    HOT_INSTALLED=$(readlink -f "$(command -v sing-box)" 2>/dev/null)
    [ -n "$HOT_INSTALLED" ] || return 1
    [ "$HOT_EXE" = "$HOT_INSTALLED" ] || return 1
    HOT_DIR=$(sudo readlink "/proc/$HOT_PID/cwd" 2>/dev/null)
    [ -n "$HOT_DIR" ] || return 1
    return 0
}

# Ask the running sing-box to apply the configuration in place and wait (up to
# 5 s) for it to confirm. Returns 0 only when the new configuration is known
# to be in force; on anything else the caller restarts as before.
# Call hot_reload_supported first: it sets HOT_PID and HOT_DIR.
reload_service() {
    log_message "User list changed. Applying it to the running sing-box (no restart)..."
    HOT_STATUS="$HOT_DIR/reload.status"
    HOT_T0=$(date +%s%N)
    case "$HOT_T0" in
        ''|*[!0-9]*) log_message "No nanosecond clock; not using the in-place path"; return 1 ;;
    esac
    if ! sudo systemctl reload sing-box; then
        log_message "Reload request failed"
        return 1
    fi
    HOT_I=0
    while [ "$HOT_I" -lt 25 ]; do
        HOT_LINE=$(sudo cat "$HOT_STATUS" 2>/dev/null)
        HOT_S_TIME=${HOT_LINE%% *}
        HOT_S_REST=${HOT_LINE#* }
        HOT_S_PID=${HOT_S_REST%% *}
        HOT_S_KIND=${HOT_S_REST#* }
        case "$HOT_S_TIME" in
            ''|*[!0-9]*) HOT_S_TIME=0 ;;
        esac
        if [ "$HOT_S_PID" = "$HOT_PID" ] && [ "$HOT_S_TIME" -ge "$HOT_T0" ]; then
            case "$HOT_S_KIND" in
                hot)
                    log_message "User list applied without a restart"
                    return 0
                    ;;
                full)
                    # More than the user list differed from what was running,
                    # so sing-box rebuilt itself in the same process.
                    if [ "$(systemctl is-active sing-box 2>/dev/null)" = "active" ]; then
                        log_message "Configuration applied by a full in-process reload"
                        return 0
                    fi
                    log_message "Full in-process reload left the service inactive"
                    return 1
                    ;;
                *)
                    log_message "sing-box refused the reload ($HOT_S_KIND)"
                    return 1
                    ;;
            esac
        fi
        HOT_I=$((HOT_I + 1))
        sleep 0.2
    done
    log_message "No confirmation of the in-place apply within 5s"
    return 1
}

check_lock() {
    if [ -f "$LOCK_FILE" ]; then
        PID=$(cat "$LOCK_FILE")
        if kill -0 "$PID" 2>/dev/null; then
            LOCK_TIME=$(stat -c %Y "$LOCK_FILE")
            CURRENT_TIME=$(date +%s)
            if [ $((CURRENT_TIME - LOCK_TIME)) -gt 300 ]; then
                log_message "Found stale lock file. Removing..."
                cleanup_lock
            else
                log_message "Another instance is running (PID: $PID). Exiting."
                exit 1
            fi
        else
            log_message "Found orphaned lock file. Removing..."
            cleanup_lock
        fi
    fi
}

rollback_config() {
    log_message "Rolling back to previous configuration..."
    cp "$CONFIG_BACKUP" "$CONFIG_PATH"
    cp "$USERS_BACKUP" "$USERS_PATH"
    cp "$SCHEME_BACKUP" "$SCHEME_PATH"
    restart_service
}

main() {
    trap cleanup_lock EXIT INT TERM

    check_lock
    echo $$ > "$LOCK_FILE"

    # [added v1.8.13 2026-09-06] `sing-monitor.sh harvest` folds the current
    # counters into pending.json under the lock and exits. Used by this repo's
    # node-daily-maintenance.sh Job 4 right before anything restarts sing-box.
    if [ "$1" = "harvest" ]; then
        harvest_stats
        exit 0
    fi

    NEED_RESTART=0
    # [hot-users 2026-12-14] 1 = something other than the user list / padding
    # scheme changed, which always takes a restart.
    NEED_FULL=0

    fetch_users || exit 1
    fetch_scheme || exit 1

    if users_differ; then
        update_config || exit 1
        NEED_RESTART=1
    fi

    if scheme_differ; then
        update_scheme || exit 1
        NEED_RESTART=1
    fi

    # The certificate renewal credential. /server/config is fetched once at
    # install and never again, so without this a rotated Cloudflare token never
    # reaches a running node: ACME renewal fails ~30 days before expiry and the
    # node stops serving TLS. Failing to apply it must NOT take the node down,
    # so unlike users/scheme this one only warns.
    if acme_differ; then
        if update_acme; then
            NEED_RESTART=1
            NEED_FULL=1
        else
            log_message "Failed to update ACME token; keeping the existing one"
        fi
    fi

    if [ "$NEED_RESTART" -eq 1 ]; then
        if ! validate_config; then
            cp "$CONFIG_BACKUP" "$CONFIG_PATH"
            cp "$USERS_BACKUP" "$USERS_PATH"
            cp "$SCHEME_BACKUP" "$SCHEME_PATH"
            exit 1
        fi
        # [hot-users 2026-12-14] Only users / padding changed and the running
        # sing-box can take them in place: no restart, no connection closed
        # (and the counters stay in memory, so no harvest is needed). Anything
        # short of a confirmed apply falls through to the restart below.
        if [ "$NEED_FULL" -eq 0 ] && hot_reload_supported; then
            if reload_service; then
                exit 0
            fi
            log_message "Falling back to a restart"
        fi
        # [added v1.8.13 2026-09-06] the per-user counters live in sing-box's
        # memory and die with the restart: harvest them into pending first.
        harvest_stats
        restart_service || rollback_config
    fi
}

main "$@"
