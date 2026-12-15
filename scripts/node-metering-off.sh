#!/bin/sh
#
# node-metering-off.sh -- reverse of Job 4 (metering) in node-daily-maintenance.sh.
#
# Installed to /usr/local/sbin/node-metering-off.sh on every metered node so
# ops can revert by hand without the maintenance script. Also what Job 4 runs
# itself when a node is metered but no longer in METERING_IPS (git revert of
# the canary list == fleet-wide rollback within one maintenance cycle).
#
# Steps, in an order that can never leave the freeze trap behind (official
# binary + experimental.v2ray_api block => `sing-box check` fails forever and
# the 10s monitor stops applying user changes):
#   1. touch the hold file so Job 4 stays out tomorrow (rm it to re-enable)
#   2. put the official package binary back: move our diverted build aside
#      (kept, not deleted), dpkg-divert --remove --rename restores .distrib
#   3. strip experimental.v2ray_api from the config
#   4. restore the pre-metering sing-monitor.sh from the newest .bak-*
#   5. sing-box check, then restart
# Nothing is deleted: the v2ray_api binary, sing-stats, pending.json and the
# monitor backups all stay on disk.
#
# [v2 2026-12-14] Two additions for nodes that also run Jobs 6 and 7 of the
# maintenance script:
#   * A binary of Job 6 at $SB_BIN (it lists the build tag with_hot_users) is
#     not this script's to move. It runs with or without the block, so it
#     stays where it is, together with its diversion and the monitor edition
#     that goes with it: steps 2 and 4 are skipped, 1, 3 and 5 apply. The copy
#     of this job's build that Job 6 kept as its way back is moved aside (kept,
#     not deleted), so that the way back from Job 6 is the package's binary.
#   * The udp_connect rule of Job 7 may only run on a binary that lists the
#     build tag with_stream_write_limit. Where the binary that is at $SB_BIN
#     after step 2 does not, step 3b takes the rule out of the config before
#     step 5 restarts onto it. (The maintenance script puts the engine and the
#     rule back on its next run if the node is still listed for them.)
#
# Usage: sudo /usr/local/sbin/node-metering-off.sh
export PATH=/usr/sbin:/sbin:/usr/bin:/bin:$PATH

CONFIG="/etc/sing-box/config.json"
MONITOR="/usr/local/bin/sing-monitor.sh"
SB_BIN="/usr/bin/sing-box"
SB_DISTRIB="/usr/bin/sing-box.distrib"
SB_KEEP="/usr/local/lib/sing-box-v2rayapi/sing-box"
SB_PREV="/usr/bin/sing-box.before-hot-users"   # [added v2] Job 6 keeps the build it replaced here
HOLD="/etc/sing-box/metering.off"
STATE="/var/lib/sing-monitor/metering.release"

log() { printf '[%s] metering-off: %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$1"; }

# 1. hold
touch "$HOLD" 2>/dev/null && log "hold file $HOLD written (rm it to let Job 4 re-enable)"

# 1b. [added v3 2026-09-05] harvest before anything below changes what is
# running or what the monitor can do: the per-user counters live in the
# metered sing-box's memory (gone at step 5's restart) and only the metering
# edition of the monitor (replaced at step 4) knows how to read them. Same
# retry as Job 4's metering_harvest, since the 10s timer may hold the lock.
if [ -x "$MONITOR" ] && grep -q '^harvest_stats()' "$MONITOR" 2>/dev/null; then
    n=0
    while [ "$n" -lt 3 ]; do
        "$MONITOR" harvest >/dev/null 2>&1 && { log "counters harvested into pending.json"; break; }
        n=$((n+1)); sleep 2
    done
    [ "$n" -lt 3 ] || log "harvest did not succeed (lock busy?), continuing anyway"
fi

# 2. binary
# [v2 2026-12-14] was: if dpkg-divert --list "$SB_BIN" 2>/dev/null | grep -q "$SB_DISTRIB"; then
# What is at $SB_BIN is asked up to three times, two seconds apart: a binary
# that fails to start for a moment is not taken for one that is not Job 6's.
HOT=0
VER=""
n=0
while [ "$n" -lt 3 ]; do
    VER=$("$SB_BIN" version 2>/dev/null) || VER=""
    [ -n "$VER" ] && break
    n=$((n+1)); [ "$n" -lt 3 ] && sleep 2
done
printf '%s\n' "$VER" | grep -q with_hot_users && HOT=1
if [ "$HOT" -eq 1 ]; then
    log "the binary at $SB_BIN is the one of Job 6 (with_hot_users): it stays, with its diversion and the monitor"
    # The build of this job that Job 6 found here and kept as its way back
    # would come back at $SB_BIN when Job 6 is taken off this node later. With
    # metering off, that way back is the package's binary (at $SB_DISTRIB,
    # where the diversion keeps it up to date), so the kept build goes aside.
    # Only when the package's binary is there to take its place.
    # [v2 2026-12-15] moved to step 3c, where it only happens once the block is
    # out of the config. was:
    # if [ -f "$SB_PREV" ] && [ -s "$SB_DISTRIB" ]; then
    #     mkdir -p "$(dirname "$SB_KEEP")" 2>/dev/null
    #     mv -f "$SB_PREV" "$SB_KEEP" 2>/dev/null \
    #         && log "the metering build kept at $SB_PREV moved aside to $SB_KEEP"
    # fi
elif dpkg-divert --list "$SB_BIN" 2>/dev/null | grep -q "$SB_DISTRIB"; then
    mkdir -p "$(dirname "$SB_KEEP")" 2>/dev/null
    if [ -f "$SB_BIN" ]; then
        mv -f "$SB_BIN" "$SB_KEEP" 2>/dev/null || rm -f "$SB_BIN"
    fi
    if dpkg-divert --remove --rename --divert "$SB_DISTRIB" "$SB_BIN"; then
        log "diversion removed, official binary back at $SB_BIN"
    else
        log "dpkg-divert --remove failed"
    fi
fi
if [ ! -x "$SB_BIN" ]; then
    log "$SB_BIN missing after un-divert, reinstalling the package"
    DEBIAN_FRONTEND=noninteractive apt-get -qq install --reinstall -o Dpkg::Options::="--force-confold" -y sing-box
fi

# 3. config: strip the block; drop an emptied experimental object
if [ -f "$CONFIG" ] && command -v jq >/dev/null 2>&1 \
   && jq -e '.experimental.v2ray_api != null' "$CONFIG" >/dev/null 2>&1; then
    cp "$CONFIG" "$CONFIG.metering-off-backup"
    NEW=$(jq 'del(.experimental.v2ray_api) | if .experimental == {} then del(.experimental) else . end' "$CONFIG")
    if [ -n "$NEW" ]; then
        printf '%s' "$NEW" > "$CONFIG.new" && [ -s "$CONFIG.new" ] && mv "$CONFIG.new" "$CONFIG" \
            && log "experimental.v2ray_api stripped from $CONFIG"
    fi
    rm -f "$CONFIG.new"
fi

# 3b. [added v2 2026-12-14] the udp_connect rule of Job 7 never stays next to a
# binary without the write limit
RULE='{"network":"udp","port":2408,"action":"route-options","udp_connect":true}'
# The binary at $SB_BIN is the one that answered in step 2 when it stayed
# there; otherwise it is the package's by now, and that one is asked.
LIMIT=0
if [ "$HOT" -eq 1 ]; then
    printf '%s\n' "$VER" | grep -q with_stream_write_limit && LIMIT=1
else
    "$SB_BIN" version 2>/dev/null | grep -q with_stream_write_limit && LIMIT=1
fi
if [ "$LIMIT" -eq 0 ] && [ -f "$CONFIG" ] && command -v jq >/dev/null 2>&1 \
   && jq -e --argjson r "$RULE" 'any(.route.rules[]?; . == $r)' "$CONFIG" >/dev/null 2>&1; then
    NEW=$(jq --argjson r "$RULE" '.route.rules = [(.route.rules // [])[] | select(. != $r)] | if .route.rules == [] then del(.route.rules) else . end | if .route == {} then del(.route) else . end' "$CONFIG")
    # A temp name of its own (step 3 and Job 4 use $CONFIG.new). The marker
    # removed with the rule is the one Job 7 keeps for "added here and not
    # taken out since".
    if [ -n "$NEW" ]; then
        printf '%s\n' "$NEW" > "$CONFIG.metering-off-new" && [ -s "$CONFIG.metering-off-new" ] \
            && { chmod --reference="$CONFIG" "$CONFIG.metering-off-new" 2>/dev/null; chown --reference="$CONFIG" "$CONFIG.metering-off-new" 2>/dev/null; :; } \
            && mv "$CONFIG.metering-off-new" "$CONFIG" \
            && { rm -f /var/lib/sing-monitor/carrier-connect.added; :; } \
            && log "udp_connect rule for UDP 2408 taken out of $CONFIG (the binary at $SB_BIN has no with_stream_write_limit)"
    fi
    rm -f "$CONFIG.metering-off-new"
fi

# 3c. [added v2 2026-12-15] On a node that keeps the binary of Job 6, this
# script has only done its work once the block is out of the config: that
# binary accepts the block, so nothing else would ever notice it. Until then
# the build kept as Job 6's way back stays where it is, the state file stays,
# and Job 4 runs this script again on its next run.
if [ "$HOT" -eq 1 ]; then
    if [ -f "$CONFIG" ] && jq -e '.experimental.v2ray_api == null' "$CONFIG" >/dev/null 2>&1; then
        if [ -f "$SB_PREV" ] && [ -s "$SB_DISTRIB" ]; then
            mkdir -p "$(dirname "$SB_KEEP")" 2>/dev/null
            mv -f "$SB_PREV" "$SB_KEEP" 2>/dev/null \
                && log "the metering build kept at $SB_PREV moved aside to $SB_KEEP"
        fi
    else
        log "the v2ray_api block could not be taken out of $CONFIG; nothing else changed, $STATE stays and the next run tries again"
        exit 1
    fi
fi

# 4. monitor script
# [v2 2026-12-14] was: if [ -n "$BAK" ] && [ -s "$BAK" ]; then
BAK=$(ls -1t "$MONITOR".bak-* 2>/dev/null | head -n1)
if [ "$HOT" -eq 1 ]; then
    log "the monitor edition that goes with the binary of Job 6 stays in place"
elif [ -n "$BAK" ] && [ -s "$BAK" ]; then
    cp "$MONITOR" "$MONITOR.metering-off-backup" 2>/dev/null
    cp "$BAK" "$MONITOR" && chmod +x "$MONITOR" && log "restored $MONITOR from $BAK"
else
    log "no $MONITOR.bak-* found, leaving the current monitor in place"
fi

rm -f "$STATE"

# 5. check + restart
if sing-box check -c "$CONFIG" >/dev/null 2>&1; then
    # [v2 2026-12-14] was: systemctl restart sing-box && log "sing-box restarted on the official binary"
    if [ "$HOT" -eq 1 ]; then
        systemctl restart sing-box && log "sing-box restarted on the binary of Job 6, without the block"
    else
        systemctl restart sing-box && log "sing-box restarted on the official binary"
    fi
else
    log "sing-box check FAILED on the stripped config, NOT restarting; inspect $CONFIG"
    exit 1
fi
echo metering-removed
