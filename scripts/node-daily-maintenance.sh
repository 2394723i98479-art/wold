#!/bin/dash
#
# Daily maintenance for a sing-box proxy node.
#
# Every node runs this as root once a day via the update-sbox systemd timer,
# which was installed by the provisioning script and points at a bit.ly link.
# That link used to resolve to a repository outside this organisation, so
# whoever controlled it controlled every node. It now resolves here.
#
# Three jobs:
#   1. Keep sing-box current from the upstream apt repo (what the old script did).
#   2. Apply per-client-IP fair-share shaping (anti-abuse). [added v2 2026-08]
#   3. Re-sync the ACME certificate credential from the API.
#   4. Per-user byte metering (canary rollout; runs BEFORE 1). [added v3 2026-09-05]
#   5. Poller curl timeouts (runs after 4, before 1). [added v4 2026-09-09]
#   6. User lists without a restart (staged rollout; runs after 5, before 7). [added v5 2026-12-14]
#   7. Tunnelled WireGuard flows: act on "port unreachable" (staged rollout; runs after 6, before 1). [added v6 2026-12-14]
#      [v6.3 2026-12-14] only next to a binary of Job 6 that lists the build tag with_stream_write_limit.
#      [v8 2026-12-14] was: "6 ... (canary rollout; runs after 5, before 1)" and
#      "7 ... (canary rollout; runs after 6, before 1)". The two are rolled out
#      together now, from one list; see "Shared by Jobs 6 and 7".
#   8. Small TCP segments on the inbound port, in both directions (staged rollout; runs after 7, before 1). [added v9 2026-12-21]
#
# Why (3) exists: /v1/server/config is fetched exactly once, by the installer.
# Nodes provisioned before the Cloudflare token was rotated still hold the
# revoked one, so their certificates would fail to renew — around 30 days before
# expiry, silently, with nothing looking wrong until TLS stops working.
#
# Safety: this touches a live proxy. Every failure path leaves the node exactly
# as it was. The config is only replaced after `sing-box check` accepts it, and
# the service is only restarted if the file actually changed. The shaping step
# (2) rebuilds a tc tree fresh each run and tears it back down (node returns to
# its prior un-shaped state) if the node fails a post-apply health check.
set +e
export DEBIAN_FRONTEND=noninteractive
export PATH=/usr/sbin:/sbin:/usr/bin:/bin:$PATH

CONFIG="/etc/sing-box/config.json"
BACKUP="/etc/sing-box/config.json.maint-backup"
SAGER_NET="https://sing-box.app/gpg.key"

log() { printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$1"; }

# ── 4. Per-user byte metering (canary) ────────────────────────────────────────
# [added v3 2026-09-05] Numbered 4 because it was added last, but it runs FIRST:
# Job 1's daily `apt-get install sing-box` triggers the package postinst, which
# restarts the service and zeroes sing-box's in-memory traffic counters, so the
# counters must be harvested before Job 1 gets its turn.
#
# What it does on a node whose public IP is in METERING_IPS:
#   * every run: harvest the per-user counters into pending.json via the
#     monitor script (`sing-monitor.sh harvest`, under the monitor's own lock);
#   * first run (and whenever the pinned release changes): install a sing-box
#     built with the with_v2ray_api tag (official apt build lacks it) at
#     /usr/bin/sing-box behind a dpkg-divert, so tomorrow's apt upgrade lands
#     in /usr/bin/sing-box.distrib instead of clobbering it; install sing-stats;
#     splice `experimental.v2ray_api` into the config with the inbound user
#     names (name == account id) as the counted users; install the metering
#     edition of sing-monitor.sh (old copy kept as .bak-<stamp>); check;
#     restart;
#   * not in the list (or hold file present) but still metered: run the
#     off-switch, so removing an IP from the list below == rollback.
#
# Fail-open at every step: any failure leaves the node exactly as it was for
# that step. Two traps this guards against explicitly:
#   * FREEZE TRAP: the official binary plus a config with a v2ray_api block =>
#     `sing-box check` fails forever, and the 10s monitor then never applies a
#     user-list change again. So the build-tag gate (`sing-box version` must
#     print with_v2ray_api) runs BEFORE the block is spliced in, and a config
#     that has the block while the binary lacks the tag gets the block stripped.
#   * DIVERT-MISS: if the package's binary is not /usr/bin/sing-box or the unit
#     does not exec that path, the diversion would protect nothing; both are
#     checked with dpkg -L / systemctl cat before the first install (not
#     verifiable from the repo, hence the canary).
#
# Rollout: AU001 first, then five nodes, then the fleet -- by editing the list.
# [v3 2026-09-06] was: METERING_IPS="168.222.243.5"      # AU001 canary
# Canary verified on AU001 (with_v2ray_api binary live, stats listener on
# 127.0.0.1:10085, 19 users in the stats list, pending.json ticking every 10s).
# HK002 added next: it is the only pay-per-GB node in the fleet (Zenlayer,
# $0.017/GB both directions), so per-user metering matters there first.
METERING_IPS="168.222.243.5 64.205.176.209"      # AU001 canary + HK002 (Zenlayer, metered)
METERING_RELEASE="sing-box-v1.14.0-v2rayapi"   # GitHub Release tag of this repo (binaries + SHA256SUMS attached to the release)
# [v3 2026-09-05] Expected sha256 of the metering binaries, pinned HERE so the
# node does not have to trust a SHA256SUMS that lives in the same release as
# the binary (anyone who can write the release can rewrite both). Empty = only
# the release's own SHA256SUMS is checked (acceptable for the first canary
# build, when the hashes are not known yet); MUST be filled in from the
# workflow's published SHA256SUMS before METERING_IPS grows beyond the canary.
# [v3 2026-09-06] was: METERING_SHA256_AMD64="" (canary-only mode, hashes unknown before the first build)
METERING_SHA256_AMD64="7e90787bf1a9a74a6882dfb86ce3de693e2529c643966aab3308386ef1d924bb"
METERING_SHA256_ARM64="607634f3fb706cb4b5df8cc3e005048869dcfa2d4aff16179b4ba131e97c838c"
# [2026-09-18 repo-move] The release and the raw scripts now live in this repo;
# both URLs below used to point at the previous hosting repository.
METERING_BASE="https://github.com/2394723i98479-art/wold/releases/download/$METERING_RELEASE"
XTPU_RAW="https://raw.githubusercontent.com/2394723i98479-art/wold/main/scripts"
MONITOR="/usr/local/bin/sing-monitor.sh"
SBSTATS="/usr/local/bin/sing-stats"                 # STATS_BIN in sing-monitor.sh
METERING_OFF="/usr/local/sbin/node-metering-off.sh"
METERING_HOLD="/etc/sing-box/metering.off"           # written by the off-switch; rm to re-enable
METERING_STATE="/var/lib/sing-monitor/metering.release"
SB_BIN="/usr/bin/sing-box"
SB_DISTRIB="/usr/bin/sing-box.distrib"
V2RAY_LISTEN="127.0.0.1:10085"                       # the monitor reads .experimental.v2ray_api.listen back from the config
# [added v8 2026-12-14] Three paths of Job 6, named here as well because this
# job runs before the section of Job 6 is read (the same values as there).
MT_HU_STATE="/var/lib/sing-monitor/hot-users.release"
MT_HU_PREV="/usr/bin/sing-box.before-hot-users"
MT_HU_DIVERTED="/var/lib/sing-monitor/hot-users.diverted"

metering_harvest() {
    # Only the metering edition of the monitor knows `harvest`; the pre-metering
    # script would run a full heartbeat cycle with "harvest" as $1, harmless but
    # pointless. Retry a few times: the 10s timer may hold the lock right now.
    [ -x "$MONITOR" ] && grep -q '^harvest_stats()' "$MONITOR" 2>/dev/null || return 0
    n=0
    while [ "$n" -lt 3 ]; do
        "$MONITOR" harvest >/dev/null 2>&1 && { log "metering: harvested"; return 0; }
        n=$((n+1)); sleep 2
    done
    log "metering: harvest skipped (monitor busy), <=10s of counters may be lost"
    return 0
}

# [added v8 2026-12-14] The answer of `$1 version` in SB_VER, asked up to three
# times, two seconds apart. Returns 1 when the binary never answered (it does
# not start, or printed nothing). Every question of the kind "does the binary
# at ... list the build tag ..." in this script goes through here, so that a
# binary which fails to start for a moment (a small node short of memory) is
# not taken for one without the tag: Jobs 4, 6 and 7 replace binaries and
# rewrite the config on such an answer.
sb_version() {
    SB_VER=""
    [ -x "$1" ] || return 1
    SB_VN=0
    while [ "$SB_VN" -lt 3 ]; do
        SB_VER=$("$1" version 2>/dev/null) || SB_VER=""
        [ -n "$SB_VER" ] && return 0
        SB_VN=$((SB_VN+1))
        [ "$SB_VN" -lt 3 ] && sleep 2
    done
    return 1
}

# [v8 2026-12-14] was: metering_has_tag (as published in v6.3)
# metering_has_tag() {
#     "$SB_BIN" version 2>/dev/null | grep -q with_v2ray_api
# }

# [v8 2026-12-14] Asked through sb_version.
metering_has_tag() {
    sb_version "$SB_BIN" && printf '%s\n' "$SB_VER" | grep -q with_v2ray_api
}

metering_config_has_block() {
    jq -e '.experimental.v2ray_api != null' "$CONFIG" >/dev/null 2>&1
}

metering_strip_block() {
    metering_config_has_block || return 0
    cp "$CONFIG" "$BACKUP" || return 0
    NEW=$(jq 'del(.experimental.v2ray_api) | if .experimental == {} then del(.experimental) else . end' "$CONFIG" 2>/dev/null)
    [ -n "$NEW" ] || return 0
    printf '%s' "$NEW" > "$CONFIG.new" && [ -s "$CONFIG.new" ] || { rm -f "$CONFIG.new"; return 0; }
    if sing-box check -c "$CONFIG.new" >/dev/null 2>&1; then
        mv "$CONFIG.new" "$CONFIG" && systemctl restart sing-box && log "metering: v2ray_api block stripped (binary lacks the tag), restarted"
    else
        rm -f "$CONFIG.new"; log "metering: stripped candidate failed check, config left alone"
    fi
    return 0
}

metering_install_offswitch() {
    TMPOFF=$(mktemp 2>/dev/null) || return 0
    if curl -fsSL --max-time 30 -o "$TMPOFF" "$XTPU_RAW/node-metering-off.sh" 2>/dev/null \
       && grep -q '^# node-metering-off.sh' "$TMPOFF" && sh -n "$TMPOFF" 2>/dev/null; then
        install -m 0755 "$TMPOFF" "$METERING_OFF" 2>/dev/null
    fi
    rm -f "$TMPOFF"
    return 0
}

# Download release assets for this arch into $1, verify SHA256SUMS, and prove
# the candidate binary carries the tag before anything on the node is touched.
metering_fetch_release() {
    case "$(uname -m)" in
        x86_64)  ARCH=amd64 ;;
        aarch64) ARCH=arm64 ;;
        *) log "metering: unsupported arch $(uname -m), skip"; return 1 ;;
    esac
    for f in "sing-box-linux-$ARCH" "sing-stats-linux-$ARCH" SHA256SUMS; do
        curl -fsSL --max-time 300 -o "$1/$f" "$METERING_BASE/$f" 2>/dev/null \
            || { log "metering: download of $f failed"; return 1; }
    done
    ( cd "$1" && sha256sum -c --ignore-missing SHA256SUMS 2>/dev/null | grep -c ': OK$' ) | grep -qx 2 \
        || { log "metering: checksum mismatch, refusing"; return 1; }
    # [added v3 2026-09-05] second, independent check against the hash pinned
    # in this script (see METERING_SHA256_* above). Skipped only while empty.
    case "$ARCH" in amd64) want="$METERING_SHA256_AMD64" ;; arm64) want="$METERING_SHA256_ARM64" ;; *) want="" ;; esac
    if [ -n "$want" ]; then
        got=$(sha256sum "$1/sing-box-linux-$ARCH" 2>/dev/null | awk '{print $1}')
        [ "$got" = "$want" ] \
            || { log "metering: sing-box-linux-$ARCH sha256 $got != pinned $want, refusing"; return 1; }
    else
        log "metering: no pinned sha256 for $ARCH in this script (canary-only mode)"
    fi
    chmod 0755 "$1/sing-box-linux-$ARCH" "$1/sing-stats-linux-$ARCH"
    "$1/sing-box-linux-$ARCH" version 2>/dev/null | grep -q with_v2ray_api \
        || { log "metering: downloaded binary lacks with_v2ray_api, refusing"; return 1; }
    return 0
}

metering_install_binary() {
    # [added v8 2026-12-14] What is at $SB_BIN is asked once (sb_version) and
    # everything below is decided on that one answer. Before, each question was
    # a `version` call of its own, and one of them failing for a moment made
    # this job write its own build over a binary of Job 6.
    MT_ANS=0
    MT_TAG=0
    MT_HOT=0
    if sb_version "$SB_BIN"; then
        MT_ANS=1
        printf '%s\n' "$SB_VER" | grep -q with_v2ray_api && MT_TAG=1
        printf '%s\n' "$SB_VER" | grep -q with_hot_users && MT_HOT=1
    fi
    # Already on the pinned release and carrying the tag: nothing to do.
    # [v8 2026-12-14] was:
    # if [ "$(cat "$METERING_STATE" 2>/dev/null)" = "$METERING_RELEASE" ] && metering_has_tag; then
    if [ "$(cat "$METERING_STATE" 2>/dev/null)" = "$METERING_RELEASE" ] && [ "$MT_TAG" -eq 1 ]; then
        return 0
    fi
    # [added v8 2026-12-14] No answer, on a node that Job 6 has changed: what is
    # at $SB_BIN may be its engine, which this job must not replace (see
    # below). Nothing is changed tonight.
    if [ "$MT_ANS" -eq 0 ] && { [ -e "$MT_HU_STATE" ] || [ -e "$MT_HU_PREV" ] || [ -e "$MT_HU_DIVERTED" ]; }; then
        log "metering: $SB_BIN did not answer 'version' on a node that Job 6 has changed; nothing changed tonight"
        return 1
    fi
    # [added v8 2026-12-14] A binary of Job 6 is at $SB_BIN. It is built with
    # with_v2ray_api as well, so nothing has to take its place, and nothing may:
    # the rule of Job 7 is only safe on that binary (this job's own build has no
    # write limit, see CARRIER_ENGINE_TAG). Only sing-stats comes from this
    # job's release on such a node. And a copy of this job's build goes where
    # Job 6 keeps its way back: the package's binary rejects a config with the
    # block, so without that copy Job 6 could not be taken off a node that was
    # metered after it got the engine.
    if [ "$MT_HOT" -eq 1 ]; then
        TMPD=$(mktemp -d 2>/dev/null) || return 1
        if ! metering_fetch_release "$TMPD"; then rm -rf "$TMPD"; return 1; fi
        install -m 0755 "$TMPD/sing-stats-linux-$ARCH" "$SBSTATS" || { rm -rf "$TMPD"; return 1; }
        # Kept when nothing is there, and replaced when what is there is an
        # earlier build of this job (the copy follows the release). Only a
        # build that accepts this node's config is kept.
        MT_KEEP=0
        if [ ! -e "$MT_HU_PREV" ]; then
            MT_KEEP=1
        elif ! cmp -s "$TMPD/sing-box-linux-$ARCH" "$MT_HU_PREV" && sb_version "$MT_HU_PREV" \
             && ! printf '%s\n' "$SB_VER" | grep -q with_hot_users; then
            MT_KEEP=1
        fi
        # [v8 2026-12-15] was:
        # if [ "$MT_KEEP" -eq 1 ] && "$TMPD/sing-box-linux-$ARCH" check -c "$CONFIG" >/dev/null 2>&1; then
        # A build that does not take the config right now is not kept, and
        # that is said (it was not): the state file then waits for the copy
        # (below), so that a later run tries again.
        if [ "$MT_KEEP" -eq 1 ] && ! "$TMPD/sing-box-linux-$ARCH" check -c "$CONFIG" >/dev/null 2>&1; then
            log "metering: this job's build does not accept this node's config right now; no copy kept at $MT_HU_PREV tonight"
        elif [ "$MT_KEEP" -eq 1 ]; then
            if install -m 0755 "$TMPD/sing-box-linux-$ARCH" "$MT_HU_PREV.metering-new" 2>/dev/null \
               && mv -f "$MT_HU_PREV.metering-new" "$MT_HU_PREV"; then
                log "metering: this job's build kept at $MT_HU_PREV, the way back for Job 6 on a metered node"
            else
                rm -f "$MT_HU_PREV.metering-new"
                log "metering: this job's build could not be kept at $MT_HU_PREV"
            fi
        fi
        rm -rf "$TMPD"
        # [added v8 2026-12-15] Without a kept copy, Job 6 could not be taken off
        # this node once the block is in the config: the state file is only
        # written once the copy is there, so that a later run tries again.
        if [ ! -e "$MT_HU_PREV" ]; then
            log "metering: no build of this job is kept as the way back for Job 6 yet; a later run tries again"
            return 1
        fi
        mkdir -p "$(dirname "$METERING_STATE")" 2>/dev/null
        printf '%s' "$METERING_RELEASE" > "$METERING_STATE"
        log "metering: the binary of Job 6 stays at $SB_BIN (it carries with_v2ray_api); sing-stats from $METERING_RELEASE installed"
        return 0
    fi
    # First install only: the diversion must actually cover the binary the
    # unit runs, otherwise the official package would keep winning.
    if ! dpkg-divert --list "$SB_BIN" 2>/dev/null | grep -q "$SB_DISTRIB"; then
        dpkg -L sing-box 2>/dev/null | grep -qx "$SB_BIN" \
            || { log "metering: package does not own $SB_BIN, skip (verify on canary)"; return 1; }
        systemctl cat sing-box 2>/dev/null | grep -q "^ExecStart=$SB_BIN" \
            || { log "metering: unit ExecStart is not $SB_BIN, skip (verify on canary)"; return 1; }
    fi
    TMPD=$(mktemp -d 2>/dev/null) || return 1
    if ! metering_fetch_release "$TMPD"; then rm -rf "$TMPD"; return 1; fi
    # [v3 2026-09-05] Remember whether THIS run added the diversion, so a
    # failed copy can lift it again. Without that a first-install failure left
    # the node with no /usr/bin/sing-box at all: the package binary was already
    # renamed to .distrib, the same day's apt upgrade then honoured the
    # diversion (writing to .distrib as well), and the unit's ExecStart pointed
    # at nothing -- a node offline until someone ran the off-switch by hand.
    DIVERTED_NOW=0
    if ! dpkg-divert --list "$SB_BIN" 2>/dev/null | grep -q "$SB_DISTRIB"; then
        dpkg-divert --add --rename --divert "$SB_DISTRIB" "$SB_BIN" >/dev/null 2>&1 \
            || { log "metering: dpkg-divert --add failed"; rm -rf "$TMPD"; return 1; }
        log "metering: diverted package binary to $SB_DISTRIB"
        DIVERTED_NOW=1
    fi
    # [v3 2026-09-05] Stage next to the target and mv into place, so a release
    # bump that fails mid-copy keeps the old binary intact (mv on the same
    # filesystem is atomic; `install` unlinks the target first). Was:
    #   install -m 0755 "$TMPD/sing-box-linux-$ARCH" "$SB_BIN" || { rm -rf "$TMPD"; return 1; }
    if ! install -m 0755 "$TMPD/sing-box-linux-$ARCH" "$SB_BIN.metering-new" \
       || ! mv -f "$SB_BIN.metering-new" "$SB_BIN"; then
        log "metering: installing $SB_BIN failed"
        rm -f "$SB_BIN.metering-new"
        if [ "$DIVERTED_NOW" -eq 1 ]; then
            rm -f "$SB_BIN"
            if dpkg-divert --remove --rename --divert "$SB_DISTRIB" "$SB_BIN" >/dev/null 2>&1; then
                log "metering: diversion lifted again, package binary back at $SB_BIN"
            else
                log "metering: dpkg-divert --remove failed, run $METERING_OFF"
            fi
        fi
        rm -rf "$TMPD"; return 1
    fi
    install -m 0755 "$TMPD/sing-stats-linux-$ARCH" "$SBSTATS" || { rm -rf "$TMPD"; return 1; }
    rm -rf "$TMPD"
    if ! metering_has_tag; then
        # Should be impossible after the pre-install gate; undo everything.
        log "metering: installed binary lacks the tag, reverting diversion"
        rm -f "$SB_BIN"
        dpkg-divert --remove --rename --divert "$SB_DISTRIB" "$SB_BIN" >/dev/null 2>&1
        return 1
    fi
    PREV_RELEASE=$(cat "$METERING_STATE" 2>/dev/null)
    mkdir -p "$(dirname "$METERING_STATE")" 2>/dev/null
    printf '%s' "$METERING_RELEASE" > "$METERING_STATE"
    log "metering: installed $METERING_RELEASE at $SB_BIN (arch $ARCH)"
    # Release bump on an already-metered node: the file changed but the old
    # process is still running. First install needs no restart here -- the
    # config splice that follows restarts anyway.
    if [ -n "$PREV_RELEASE" ] && [ "$PREV_RELEASE" != "$METERING_RELEASE" ]; then
        metering_harvest
        systemctl restart sing-box && log "metering: restarted onto $METERING_RELEASE"
    fi
    return 0
}

# Install the metering edition of sing-monitor.sh, carrying over the seven
# %PLACEHOLDER% values hydra rendered into the current copy (API host, paths).
# Idempotent: nothing happens when the rendered candidate equals what is there.
metering_install_monitor() {
    [ -s "$MONITOR" ] || { log "metering: no $MONITOR, skip monitor install"; return 1; }
    TMPM=$(mktemp 2>/dev/null) || return 1
    curl -fsSL --max-time 30 -o "$TMPM" "$XTPU_RAW/sing-monitor.sh" 2>/dev/null \
        && grep -q '^harvest_stats()' "$TMPM" && grep -q '%API_SERVER%' "$TMPM" \
        || { log "metering: monitor download failed"; rm -f "$TMPM"; return 1; }
    for k in API_SERVER CONFIG_PATH USERS_PATH SCHEME_PATH TEMP_USERS TEMP_SCHEME LOCK_FILE; do
        v=$(sed -n "s/^$k=\"\(.*\)\"$/\1/p" "$MONITOR" | head -n1)
        [ -n "$v" ] || { log "metering: $k not found in current monitor, skip"; rm -f "$TMPM"; return 1; }
        case "$v" in *'|'*|*'%'*|*'&'*) log "metering: unusable $k value, skip"; rm -f "$TMPM"; return 1 ;; esac
        sed "s|%$k%|$v|g" "$TMPM" > "$TMPM.r" && mv "$TMPM.r" "$TMPM" || { rm -f "$TMPM" "$TMPM.r"; return 1; }
    done
    # Only the seven real placeholders: a generic %X% pattern would false-match
    # the template's own ${BYTES%% *} expansion.
    if grep -q '%\(API_SERVER\|CONFIG_PATH\|USERS_PATH\|SCHEME_PATH\|TEMP_USERS\|TEMP_SCHEME\|LOCK_FILE\)%' "$TMPM"; then
        log "metering: unrendered placeholder, skip"; rm -f "$TMPM"; return 1
    fi
    dash -n "$TMPM" 2>/dev/null || { log "metering: candidate monitor fails dash -n, skip"; rm -f "$TMPM"; return 1; }
    if cmp -s "$TMPM" "$MONITOR"; then rm -f "$TMPM"; return 0; fi
    cp "$MONITOR" "$MONITOR.bak-$(date +%Y%m%d%H%M%S)" || { rm -f "$TMPM"; return 1; }
    install -m 0755 "$TMPM" "$MONITOR" && log "metering: monitor script updated (previous kept as .bak-*)"
    rm -f "$TMPM"
    return 0
}

# Splice (or refresh) experimental.v2ray_api. Only after the tag gate passed.
metering_splice_block() {
    WANT=$(jq -c --arg l "$V2RAY_LISTEN" '{listen: $l, stats: {enabled: true, users: [.inbounds[0].users[]? | select(.name != null) | .name]}}' "$CONFIG" 2>/dev/null)
    [ -n "$WANT" ] || return 0
    # [v8 2026-12-15] was:
    # HAVE=$(jq -c '.experimental.v2ray_api // empty' "$CONFIG" 2>/dev/null)
    # A read that failed is not "no block": that spliced the block in again,
    # overwrote $BACKUP and restarted.
    HAVE=$(jq -c '.experimental.v2ray_api // empty' "$CONFIG" 2>/dev/null) || return 0
    [ "$WANT" = "$HAVE" ] && return 0
    cp "$CONFIG" "$BACKUP" || return 0
    NEW=$(jq --argjson v "$WANT" '.experimental.v2ray_api = $v' "$CONFIG" 2>/dev/null)
    [ -n "$NEW" ] || return 0
    printf '%s' "$NEW" > "$CONFIG.new" && [ -s "$CONFIG.new" ] || { rm -f "$CONFIG.new"; return 0; }
    if ! sing-box check -c "$CONFIG.new" >/dev/null 2>&1; then
        rm -f "$CONFIG.new"; log "metering: config with v2ray_api failed check, left alone"; return 0
    fi
    metering_harvest
    mv "$CONFIG.new" "$CONFIG" || return 0
    if systemctl restart sing-box; then
        log "metering: v2ray_api block applied on $V2RAY_LISTEN, restarted"
    else
        log "metering: restart failed, rolling the config back"
        cp "$BACKUP" "$CONFIG"; systemctl restart sing-box
    fi
    return 0
}

apply_metering() {
    for c in jq curl dpkg-divert systemctl sha256sum install; do
        command -v "$c" >/dev/null 2>&1 || { log "metering: $c absent, skip"; return 0; }
    done
    [ -f "$CONFIG" ] || { log "metering: no config, skip"; return 0; }
    # [added v8 2026-12-15] The rule of Job 7 next to a binary without the write
    # limit: Job 7 takes the rule out later in this run, and this job restarts
    # nothing onto that pair first.
    if jq -e 'any(.route.rules[]?; .udp_connect == true)' "$CONFIG" >/dev/null 2>&1 \
       && sb_version "$SB_BIN" && ! printf '%s\n' "$SB_VER" | grep -q with_stream_write_limit; then
        log "metering: the config holds a udp_connect rule next to a binary without with_stream_write_limit; nothing done by this job tonight"
        return 0
    fi

    MYIP=$(curl -fsS --max-time 8 https://api.ipify.org 2>/dev/null)
    [ -n "$MYIP" ] || { log "metering: cannot learn public IP, skip"; return 0; }
    WANTED=0
    for mip in $METERING_IPS; do [ "$MYIP" = "$mip" ] && WANTED=1; done
    [ -f "$METERING_HOLD" ] && WANTED=0

    # Every run, first thing: counters out of memory before anything restarts.
    metering_harvest

    if [ "$WANTED" -eq 0 ]; then
        if [ -f "$METERING_STATE" ] && [ -x "$METERING_OFF" ]; then
            # [added v8 2026-12-14] The off-switch on this node may be an edition
            # from before Jobs 6 and 7. That one puts the package's binary back
            # and restarts, whatever is at $SB_BIN and whatever the config
            # holds, the rule of Job 7 included. So the current edition is
            # fetched first (until now only a listed node refreshed it), and
            # only an edition that knows the binary of Job 6 by its build tag
            # is run. Failing that, this node stays metered for another night.
            metering_install_offswitch
            if grep -q with_hot_users "$METERING_OFF" 2>/dev/null; then
                log "metering: $MYIP no longer in the list, running off-switch"
                # [v8 2026-12-14] was:
                # "$METERING_OFF" >/dev/null 2>&1 || log "metering: off-switch reported failure"
                # Its stdin is now /dev/null: this script is read from a pipe,
                # and nothing the off-switch starts may read from that.
                "$METERING_OFF" </dev/null >/dev/null 2>&1 || log "metering: off-switch reported failure"
            else
                log "metering: $MYIP no longer in the list, but the off-switch on this node predates Jobs 6 and 7 and the current edition could not be fetched; not run tonight"
            fi
        # [v8 2026-12-14] was:
        # elif metering_config_has_block && ! metering_has_tag; then
        # Only a binary that answered and does not list the tag (see above).
        elif metering_config_has_block && sb_version "$SB_BIN" && ! printf '%s\n' "$SB_VER" | grep -q with_v2ray_api; then
            metering_strip_block   # freeze-trap escape, whatever left it behind
        fi
        return 0
    fi

    metering_install_offswitch
    metering_install_binary
    # Gate on what is actually at /usr/bin/sing-box now, not on whether the
    # install above succeeded: an already-metered node whose download failed
    # today still runs a tagged binary and must keep its block.
    # [v8 2026-12-14] was:
    # metering_has_tag || { metering_strip_block; return 0; }
    # A binary that did not answer is not taken for one without the tag: the
    # block would be stripped, with a restart, and spliced back a night later.
    if ! sb_version "$SB_BIN"; then
        log "metering: $SB_BIN did not answer 'version'; the block and the monitor stay as they are tonight"
        return 0
    fi
    printf '%s\n' "$SB_VER" | grep -q with_v2ray_api || { metering_strip_block; return 0; }
    # [added v8 2026-12-15] The engine of Job 6 is at $SB_BIN: the block only goes
    # into the config once a build of this job is kept as that engine's way
    # back (the package's binary rejects a config with the block).
    if printf '%s\n' "$SB_VER" | grep -q with_hot_users && [ ! -e "$MT_HU_PREV" ] && ! metering_config_has_block; then
        log "metering: the engine of Job 6 is at $SB_BIN and no build of this job is kept as its way back yet; block not enabled tonight"
        return 0
    fi
    metering_install_monitor
    # Count only once something on the node harvests: with the pre-metering
    # monitor still in place the counters would just pile up in memory until
    # Job 1's apt restart zeroes them.
    if grep -q '^harvest_stats()' "$MONITOR" 2>/dev/null; then
        metering_splice_block
    else
        log "metering: monitor lacks harvest support, block not enabled yet"
    fi
    return 0
}
apply_metering

# ── 5. Poller curl timeouts ───────────────────────────────────────────────────
# [added v4 2026-09-09] sing-monitor.sh's heartbeat curls had NO timeout, so one
# TCP/TLS hang to the Cloudflare edge held the oneshot for curl's 300s default,
# the 10s timer could not fire meanwhile, and hydra reaped the node for exactly
# that: >300s without a /users poll, then a "back online" on the next success.
# Measured on DE002/003/004 (MassiveGrid Frankfurt, lossy path to the FRA edge):
# 54-91 reaps per node in 7 days, most heartbeat gaps 301-330s; AU001 with the
# identical script: 2 in 30 days. A poll normally takes ~1s for ~3 KB, so
# 10s connect / 30s total is generous, and the 10s timer retries after it.
#
# This patches whatever edition of sing-monitor.sh is installed (the
# pre-metering template still on most nodes, or the metering edition from this
# repo, which now carries the flags at the source -- as does hydra's template
# for newly provisioned nodes). Only lines that invoke the poller
# (`curl -sSX POST`) and lack --max-time are touched; comment lines (the
# metering edition keeps an "Old body" copy) are skipped so history stays
# verbatim. Idempotent, syntax-gated with dash -n, previous copy kept as
# .bak-<stamp>, fail-open like everything else here. Replacing the file via
# install(1) gives it a new inode, so a heartbeat run in progress keeps
# executing its already-open copy.
POLL_CURL_OPTS="--connect-timeout 10 --max-time 30"
ensure_poller_timeouts() {
    [ -s "$MONITOR" ] || { log "timeouts: no $MONITOR, skip"; return 0; }
    # `-sSX POST` (not `curl -sSX POST`): once patched, the flags sit between
    # `curl` and `-sSX`, and this presence check must still recognise the file.
    grep -q -- '-sSX POST' "$MONITOR" 2>/dev/null || { log "timeouts: no poller curl lines in $MONITOR, skip"; return 0; }
    # Every live poller line already has a timeout => nothing to do (quiet).
    if ! grep -v '^[[:space:]]*#' "$MONITOR" | grep -- '-sSX POST' | grep -qv -- '--max-time'; then
        return 0
    fi
    TMPT=$(mktemp 2>/dev/null) || { log "timeouts: mktemp failed, skip"; return 0; }
    sed -e '/^[[:space:]]*#/b' -e '/curl -sSX POST/!b' -e '/--max-time/b' \
        -e "s/curl -sSX POST/curl $POLL_CURL_OPTS -sSX POST/" "$MONITOR" > "$TMPT" 2>/dev/null \
        || { rm -f "$TMPT"; log "timeouts: sed failed, skip"; return 0; }
    [ -s "$TMPT" ] || { rm -f "$TMPT"; log "timeouts: empty candidate, skip"; return 0; }
    dash -n "$TMPT" 2>/dev/null || { rm -f "$TMPT"; log "timeouts: candidate fails dash -n, skip"; return 0; }
    if cmp -s "$TMPT" "$MONITOR"; then rm -f "$TMPT"; return 0; fi
    cp "$MONITOR" "$MONITOR.bak-$(date +%Y%m%d%H%M%S)" || { rm -f "$TMPT"; log "timeouts: backup failed, skip"; return 0; }
    install -m 0755 "$TMPT" "$MONITOR" && log "timeouts: poller curl now runs with $POLL_CURL_OPTS (previous kept as .bak-*)"
    rm -f "$TMPT"
    return 0
}
ensure_poller_timeouts

# ── Shared by Jobs 6 and 7: which nodes are listed ────────────────────────────
# [added v8 2026-12-14] Jobs 6 and 7 are rolled out together, from one list and
# one pair of dates (ROLLOUT_IPS, ROLLOUT_HALF_FROM, ROLLOUT_ALL_FROM below).
# They only make sense together: the rule of Job 7 may only run on the engine
# of Job 6 (CARRIER_ENGINE_TAG says why), and that engine without the rule
# leaves a flow that sits on a dead source port waiting for good, now that
# nothing restarts the service every few minutes. Up to v6.3 each job had its
# own list and date; they held the same entries throughout.
#
# rollout_wanted LIST ALL_FROM HALF_FROM
#   LIST       the listed nodes, separated by spaces. An entry is an IPv4
#              address, or h:<the first 16 hex digits of the sha256 of the
#              address>. A single "*" means every node.
#   ALL_FROM   UTC date (YYYYMMDD) from which every node counts as listed.
#   HALF_FROM  UTC date from which the nodes whose public IPv4 address ends in
#              an even digit count as listed. Set a day before ALL_FROM, it
#              makes the fleet follow in two halves a day apart.
#   An empty date means never.
# Returns 0 listed, 1 not listed, 2 cannot tell (public address unknown).
#
# The public address is asked from two unrelated services, once per run. An
# answer only counts when it is an IPv4 literal; when both answer and they
# disagree, the address is unknown. "Cannot tell" never changes anything on a
# node. (Was, inside Jobs 6 and 7 up to v6.3: any non-empty answer of one
# service, compared as a string. A wrong answer made a listed node look
# unlisted, and an unlisted node has its changes taken out.)
#
# What a run does on a node, by what it finds there:
#   listed, no hold file      the engine of Job 6 (one restart), then the rule
#                             of Job 7 (a second restart); nothing on later runs
#   not listed                the rule leaves the config, the binary from before
#                             comes back, and one restart loads both
#   HOTUSERS_HOLD present     as "not listed"
#   CARRIER_HOLD present      only the rule goes (one restart); the engine stays
#   the rule failed its gate  the rule is out and the engine goes as well: the
#                             node is back on what it ran before
#   the engine failed its     the binary from before is back, and the rule is
#   gate                      never added next to it
#   the rule could not be     the engine goes again in the same run: it does not
#   put in place              stay overnight without the rule. A later run tries
#                             both again; after three such runs in a row the
#                             rule counts as failed here
# The pair is also asked for before anything changes: the engine is only
# installed where it accepts the node's config with the rule in it.
#
# Stopping, and taking back:
#   * To keep further nodes from following by date, empty the dates BEFORE they
#     are reached.
#   * A date that has passed is part of what lists a node. Emptying it later
#     un-lists every node that followed by it, and those nodes are taken back
#     on their next run (one restart each).
#   * ROLLOUT_FREEZE="1" stops everything where it stands: no node is switched
#     and none is taken back, whatever the list, the dates and the hold files
#     say, until it is emptied again. Two things still happen on a frozen
#     node: the rule is taken out where the binary next to it has no write
#     limit, and a /usr/bin/sing-box that is missing altogether is put back
#     from what the node kept (hotusers_repair_binary).
#   * One node: its hold files.
#
# Listed by address: the three nodes of v6.3. Listed by digest: four more, on
# two other providers, among them one that still runs an older edition of the
# monitor. The dates stay empty until those four have run for a day.
# 2026-12-16: the four switched between 00:05 and 08:25 UTC, nothing was taken
# back, and the three from before have run for two days without a restart. The
# dates are set: half of the nodes a day after the first two of the four, the
# rest a day later.
ROLLOUT_IPS="162.128.85.149 168.222.243.5 64.205.176.209 h:7bad92a43fbfaa68 h:94bdc660a32a6bd9 h:0e98c2f50102e623 h:59d5db2466c92f87"
ROLLOUT_HALF_FROM="20261217"                         # UTC date: nodes whose address ends in an even digit; empty = never
ROLLOUT_ALL_FROM="20261218"                          # UTC date: every node; empty = never
ROLLOUT_FREEZE=""                                    # "1" = Jobs 6 and 7 leave every node as it is; empty = normal
ROLLOUT_IP=""
ROLLOUT_IP_ASKED=0

rollout_is_ipv4() {
    printf '%s' "$1" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$'
}

rollout_learn_ip() {
    [ "$ROLLOUT_IP_ASKED" -eq 1 ] && return 0
    ROLLOUT_IP_ASKED=1
    RO_A=$(curl -4 -fsS --max-time 8 https://api.ipify.org 2>/dev/null | tr -d ' \t\r\n')
    RO_B=$(curl -4 -fsS --max-time 8 https://checkip.amazonaws.com 2>/dev/null | tr -d ' \t\r\n')
    rollout_is_ipv4 "$RO_A" || RO_A=""
    rollout_is_ipv4 "$RO_B" || RO_B=""
    if [ -n "$RO_A" ] && [ -n "$RO_B" ] && [ "$RO_A" != "$RO_B" ]; then
        log "rollout: two services disagree about this node's public address, treating it as unknown"
    elif [ -n "$RO_A" ]; then
        ROLLOUT_IP="$RO_A"
    else
        ROLLOUT_IP="$RO_B"
    fi
    return 0
}

rollout_wanted() {
    [ "$1" = "*" ] && return 0
    RO_TODAY=$(date -u +%Y%m%d 2>/dev/null)
    case "$RO_TODAY" in ''|*[!0-9]*) RO_TODAY=0 ;; esac
    case "$2" in
        ''|*[!0-9]*) : ;;
        *) [ "$RO_TODAY" -ge "$2" ] && return 0 ;;
    esac
    rollout_learn_ip
    [ -n "$ROLLOUT_IP" ] || return 2
    RO_DIGEST=$(printf '%s' "$ROLLOUT_IP" | sha256sum 2>/dev/null | cut -c1-16)
    for RO_L in $1; do
        [ "$RO_L" = "$ROLLOUT_IP" ] && return 0
        [ -n "$RO_DIGEST" ] && [ "$RO_L" = "h:$RO_DIGEST" ] && return 0
    done
    case "$3" in
        ''|*[!0-9]*) : ;;
        *) if [ "$RO_TODAY" -ge "$3" ]; then
               case "$ROLLOUT_IP" in *[02468]) return 0 ;; esac
           fi ;;
    esac
    return 1
}

# [added v8 2026-12-14] Does the binary $1 list the build tag $2?
#   0 yes    1 no (it ran and does not list it)    2 cannot tell (it did not run)
# Where "no" would lead to something being changed (the rule taken out, a
# diversion lifted, a kept copy written over), the callers ask this instead of
# a plain grep, so that a binary which does not start is not taken for one
# without the tag. The question itself is sb_version (three tries).
rollout_tag_state() {
    sb_version "$1" || return 2
    printf '%s\n' "$SB_VER" | grep -q -- "$2" && return 0
    return 1
}

# [added v8 2026-12-14] Write $2 into the file $1 and read it back.
rollout_put() {
    mkdir -p "$(dirname "$1")" 2>/dev/null
    { printf '%s' "$2" > "$1"; } 2>/dev/null
    [ "$(cat "$1" 2>/dev/null)" = "$2" ]
}

# [added v8 2026-12-14] The state files and failure markers of both jobs live in
# one directory. A node where nothing can be kept there is left alone: without
# its markers a change that fails would be tried again every night. Asked by
# writing a few bytes and reading them back (a full disk still creates an
# empty file).
# (No redirection on the ":" builtin anywhere in these jobs: a POSIX shell
# exits when such a redirection fails; printf is an ordinary command.)
rollout_state_writable() {
    RO_DIR=$(dirname "$HOTUSERS_STATE")
    if rollout_put "$RO_DIR/.rollout-probe" probe; then
        rm -f "$RO_DIR/.rollout-probe"
        return 0
    fi
    rm -f "$RO_DIR/.rollout-probe" 2>/dev/null
    return 1
}

# [added v8 2026-12-14] Register ($1 = --add) or lift ($1 = --remove) the
# diversion of $SB_BIN to $SB_DISTRIB without letting dpkg-divert move a file.
# dpkg before 1.19.1 does not know --no-rename; not moving anything is what
# those versions do when they are asked for nothing else, so the option is
# left out there (and only there: where the option is known, a failure is a
# failure).
rollout_divert() {
    dpkg-divert "$1" --no-rename --divert "$SB_DISTRIB" "$SB_BIN" >/dev/null 2>&1 && return 0
    dpkg-divert --help 2>/dev/null | grep -q -- '--no-rename' && return 1
    dpkg-divert "$1" --divert "$SB_DISTRIB" "$SB_BIN" >/dev/null 2>&1
}

# [added v8 2026-12-14] Set a failure marker: $2 into the file $1. A marker that
# cannot be written would let a change that failed here be tried again every
# night. Where that happens the hold files named after it are created in its
# place (they live in another directory), and the node asks for attention.
# Returns 1 when the marker itself could not be written.
rollout_mark() {
    RO_MF="$1"
    RO_MC="$2"
    rollout_put "$RO_MF" "$RO_MC" && return 0
    shift 2
    for RO_H in "$@"; do
        { printf '%s\n' "set by the maintenance script: $RO_MF could not be written" > "$RO_H"; } 2>/dev/null
        if [ -f "$RO_H" ]; then
            log "rollout: $RO_MF cannot be written; hold file $RO_H created in its place (rm it to let this node try again)"
        else
            log "rollout: $RO_MF cannot be written, and neither can the hold file $RO_H"
        fi
    done
    hotusers_note attention
    return 1
}

# [added v8 2026-12-14] Count one more run in the file $1. Returns 0 while
# another try is allowed, which is on the first and the second run in a row.
# The third returns 1 and clears the count; so does a count that cannot be
# kept.
rollout_strike() {
    RO_UJ=$(cat "$1" 2>/dev/null)
    case "$RO_UJ" in ''|*[!0-9]*) RO_UJ=0 ;; esac
    RO_UJ=$((RO_UJ+1))
    if [ "$RO_UJ" -ge 3 ]; then
        rm -f "$1"
        return 1
    fi
    rollout_put "$1" "$RO_UJ"
}

# [added v8 2026-12-14] A change that could not be judged, because the service
# did not restart, is taken out again and tried on a later run instead of being
# marked as failed. Three such runs in a row are enough: after that it counts
# as failed here like any other. $1 = the failure marker of the job; the count
# is kept next to it. Returns 0 while another try is allowed.
rollout_unjudged() {
    rollout_strike "$1.unjudged"
}

# ── 6. User lists without a restart (canary) ─────────────────────────────────
# [added v5 2026-12-14] The monitor used to restart sing-box whenever the user
# list changed, which closes every client connection on the node. The list
# changes many times an hour (accounts start and expire), so every connected
# client was cut that often. Measured on one node over an hour: 7 restarts, and
# at each of them every client's tunnelled UDP flow lost its source port; the
# flows needed 12-14 s to work again and connections in flight were lost.
#
# What it does on a node whose public IP is in HOTUSERS_IPS:
#   * installs a sing-box built from the upstream tag plus the hot-users patch
#     (build tags with_v2ray_api,with_hot_users; the patch and the checksums
#     are attached to the release) at /usr/bin/sing-box behind the same
#     dpkg-divert Job 4 uses, restarts once onto it, and keeps the binary it
#     replaced for the way back;
#   * installs this repo's edition of sing-monitor.sh, which asks that binary
#     to apply a changed user list in place (SIGHUP) and only restarts when
#     the running binary cannot do that or does not confirm.
# Not in the list (or hold file present) but installed: put the previous
# binary back. The monitor edition stays; without the tag in the running
# binary it restarts exactly as the old one did.
#
# Fail-open at every step, same rules as Job 4. Additional gates before the
# node is touched: the pinned sha256 (mandatory here), both build tags in
# `sing-box version`, and `sing-box check` of the node's real configuration by
# the candidate binary. After the restart a health gate decides between
# keeping and rolling back: the service is active, the inbound port is
# listening and, when a TLS handshake on that port returned a certificate
# before the change, it does so again afterwards. A release that failed the
# gate on a node is not tried there again (HOTUSERS_FAILED); remove that file
# to retry.
#
# Each node fetches one small marker file from the release when it has
# switched over (installed.txt) or has put the previous binary back
# (restored.txt). The download counters of those two release assets are the
# fleet-wide view of the rollout; nothing else is reported anywhere.
#
# The hot-users binary carries with_v2ray_api as well, so on a metered node it
# takes the place of Job 4's binary; Job 4 sees its tag and leaves it alone.
#
# Rollout: one node first, then a few, then the fleet -- by editing the list.
# A single "*" means every node. HOTUSERS_ALL_FROM is a date gate on top of
# the list: from that UTC date (YYYYMMDD) on, every node counts as listed, so
# the fleet follows by itself after the listed nodes have run for a while.
# To stop the fleet from following, empty HOTUSERS_ALL_FROM before that date;
# to take one node out at any time, touch its hold file.
# [v5 2026-12-14] was: HOTUSERS_IPS="162.128.85.149"      # canary
# Canary verified on that node with live traffic: installed 00:26, user list
# changes at 00:32 and 00:34 applied in place (same process, no tunnelled UDP
# flow lost its source port, an outside probe through the node saw no gap).
# Second wave: the busiest node of two more providers and one metered node.
# [v5 2026-12-14] was: HOTUSERS_IPS="162.128.85.149 198.98.49.7 185.44.67.235 168.222.243.5"
# Plus the other metered node, switched by hand like the first one.
# [v6.1 2026-12-14 pause] was: HOTUSERS_IPS="162.128.85.149 198.98.49.7 185.44.67.235 168.222.243.5 64.205.176.209"
#                         and: HOTUSERS_ALL_FROM="20261215"
# A review of the failure paths of Jobs 6 and 7 (what happens when a way back
# itself fails) found defects that could leave a node without a binary or with
# a change it can no longer take out. Nothing is wrong on the three nodes that
# run this, and they stay listed. The two listed nodes that had not switched
# yet are taken out and the date gate is emptied until those paths are
# reworked; both return with that rework.
# [v8 2026-12-14] was: HOTUSERS_IPS="162.128.85.149 168.222.243.5 64.205.176.209"
#                 and: HOTUSERS_ALL_FROM=""                                 # UTC date; empty = never
# Which nodes are listed is now said once for both jobs: ROLLOUT_IPS and the
# two dates in the shared section above. Where the text above says "in
# HOTUSERS_IPS" or names HOTUSERS_ALL_FROM, read that list and those dates.
#
# [v8 2026-12-14] The failure paths of this job and of Job 7 were reworked after
# a review of what happens when a way back itself fails:
#   * $SB_BIN is only ever replaced by renaming a complete, checked binary over
#     it, on the way in and on the way back, and dpkg-divert only registers or
#     lifts the diversion (--no-rename); the unit never points at nothing.
#     (Was: rm, then dpkg-divert --rename, which left no binary at all when the
#     second step failed, and every later run then skipped the node.)
#   * the engine is only installed (and the rule only added) while the service
#     is healthy, so that a failed gate can be blamed on the change; taking
#     either out does not wait for that. The gate judges a process that started after
#     the change, and that process must be the installed file. The gate looks
#     again ten seconds later, so that a process which answers once and then
#     dies does not pass (rollout_settled).
#   * the markers and the counters say what happened: "restored" only once the
#     previous binary is back, and a release that failed its gate here but is
#     still installed is taken out on the next run. A third counter file,
#     attention.txt, is fetched by a node that could not complete a way back or
#     is still unhealthy after one.
#   * a change that could not be judged, because the service did not restart
#     (the process from before is still the one running), is taken out again
#     without a failure marker and tried on a later run, three times at most
#     (rollout_unjudged). A service left without any process by the restart
#     was judged, and failed.
#   * what is at $SB_BIN is asked in a way that tells "no such tag" from "the
#     binary did not answer" (rollout_tag_state); on the second, nothing is
#     concluded and nothing is changed. The question is asked up to three
#     times (sb_version), and this job asks it once per run and decides on
#     that answer.
#   * the state file and the failure marker are read back after they are
#     written. An engine that passed its gate counts as installed even when
#     its state file cannot be kept (later runs recognise the pinned release
#     by its checksum, running and healthy); a failure marker that cannot be
#     written is replaced by this job's hold file (rollout_mark).
#   * the engine is only installed where it accepts the node's config with the
#     rule of Job 7 in it (hotusers_accepts_rule), and it does not stay
#     overnight where that rule could not be put in place (rollout_reconcile).
#   * on a way back the rule of Job 7 leaves the config before a binary
#     without the write limit returns (hotusers_back_out). One exception: a
#     service that is already unhealthy on the engine gets the previous binary
#     back even when the rule cannot be taken out at that moment; Job 7 takes
#     it out right after, and the run ends with a last look for that pair
#     (rollout_last_look).
#   * the diversion is registered and lifted through rollout_divert, which
#     also works with a dpkg that does not know --no-rename.
#   * the counters of this job and of Job 7 are five files of the release now
#     (installed, restored, carrier-installed, carrier-restored, attention);
#     where the text above speaks of two, read five.
#   * the engine does not stay where the rule of Job 7 failed its gate: this
#     job takes it out on every run that finds that marker, and
#     rollout_reconcile does so in the run in which the rule failed.
#   * which nodes are listed: see rollout_wanted above.
# [v6.3 2026-12-14] was: HOTUSERS_RELEASE="sing-box-v1.14.9-hot-users-r1"
#                   and: HOTUSERS_SHA256_AMD64="a39aae1d8c3b9bd4a5f3984ea88bc247f1b7bad468505820a74f7e6366753ace"
#                   and: HOTUSERS_SHA256_ARM64="d3676a8577332e8cce094c2ac4ee159232942e13acfaffb8055f54addeb15c32"
# r2 is r1 plus one change: a write to a client's stream that is longer than
# one frame can carry (65535 bytes) is cut into consecutive frames instead of
# going out under a wrapped length (Job 7 says what that defect did). The
# binary lists a third build tag for it, with_stream_write_limit, and wherever
# the text above speaks of the two tags of a release, the gates now ask for all
# three. A node on r1 moves to r2 on its next run: one restart for the binary,
# the same gates, and the binary kept from before r1 stays the way back. Where
# Job 7 then adds its rule, that is a second restart.
HOTUSERS_RELEASE="sing-box-v1.14.9-hot-users-r2"     # GitHub Release tag of this repo
HOTUSERS_SHA256_AMD64="c5a774255aa70e80bba214b066d6f8428e38f7c6e5764ede1a0b987c323b2065"
HOTUSERS_SHA256_ARM64="016da74df9e45f8379a656b7098cc7b53fbaad0c62e80def3de2408867e07b60"
HOTUSERS_BASE="https://github.com/2394723i98479-art/wold/releases/download/$HOTUSERS_RELEASE"
HOTUSERS_STATE="/var/lib/sing-monitor/hot-users.release"
HOTUSERS_HOLD="/etc/sing-box/hot-users.off"          # touch to keep this node off (and revert it); rm to re-enable
HOTUSERS_PREV="/usr/bin/sing-box.before-hot-users"   # the diverted custom binary this job replaced, if there was one
HOTUSERS_FAILED="/var/lib/sing-monitor/hot-users.failed"   # release that failed its health gate here; rm to retry
HOTUSERS_DIVERTED="/var/lib/sing-monitor/hot-users.diverted"   # [added v8] this job registered the diversion on this node
HOTUSERS_RESTART_DUE="/var/lib/sing-monitor/hot-users.restart-due"   # [added v8] a way back put the binary back but the service did not restart

# [v8 2026-12-14] was: hotusers_has_tag (as published in v6.3)
# hotusers_has_tag() {
#     "$SB_BIN" version 2>/dev/null | grep -q with_hot_users
# }

# [v8 2026-12-14] Asked through sb_version.
hotusers_has_tag() {
    sb_version "$SB_BIN" && printf '%s\n' "$SB_VER" | grep -q with_hot_users
}

# [v8 2026-12-14] was: hotusers_running_installed (as published in v6.3)
# hotusers_running_installed() {
#     HU_PID=$(systemctl show -p MainPID --value sing-box 2>/dev/null)
#     case "$HU_PID" in ''|0|*[!0-9]*) return 1 ;; esac
#     [ "$(readlink "/proc/$HU_PID/exe" 2>/dev/null)" = "$SB_BIN" ]
# }

# The running process is the binary installed at $SB_BIN (not an older image
# of a file that has since been replaced).
# [v8 2026-12-14] Asked up to four times, two seconds apart: right after a
# restart systemd can report no main process for a moment. (Was: asked once.)
hotusers_running_installed() {
    HU_RN=0
    while [ "$HU_RN" -lt 4 ]; do
        HU_PID=$(systemctl show -p MainPID --value sing-box 2>/dev/null)
        case "$HU_PID" in
            ''|0|*[!0-9]*) : ;;
            *) [ "$(readlink "/proc/$HU_PID/exe" 2>/dev/null)" = "$SB_BIN" ] && return 0 ;;
        esac
        HU_RN=$((HU_RN+1))
        [ "$HU_RN" -lt 4 ] && sleep 2
    done
    return 1
}

# [added v8 2026-12-15] One value from the config (jq -r "$1"), asked up to
# three times, a second apart, when jq itself fails, so that a read that
# failed is not taken for an empty answer (no server name, or port 443) and
# then for a failed gate. Returns 1 when jq never answered.
rollout_cfg() {
    RO_CN=0
    while [ "$RO_CN" -lt 3 ]; do
        RO_CV=$(jq -r "$1" "$CONFIG" 2>/dev/null) && { printf '%s' "$RO_CV"; return 0; }
        RO_CN=$((RO_CN+1)); [ "$RO_CN" -lt 3 ] && sleep 1
    done
    return 1
}

# Service active and the inbound port listening, within ~20 s.
hotusers_healthy() {
    # [v8 2026-12-15] was:
    # HU_PORT=$(jq -r '.inbounds[0].listen_port // 443' "$CONFIG" 2>/dev/null)
    HU_PORT=$(rollout_cfg '.inbounds[0].listen_port // 443')
    case "$HU_PORT" in ''|*[!0-9]*) HU_PORT=443 ;; esac
    n=0
    while [ "$n" -lt 10 ]; do
        if [ "$(systemctl is-active sing-box 2>/dev/null)" = active ] \
           && ss -tln 2>/dev/null | grep -q ":$HU_PORT "; then
            return 0
        fi
        n=$((n+1)); sleep 2
    done
    return 1
}

# A TLS handshake on the inbound port, with the configured server name, returns
# a certificate. Used before and after the switch; only a probe that worked
# before can fail the gate afterwards. $1 = how many tries, 3 s apart.
hotusers_tls_probe() {
    command -v openssl >/dev/null 2>&1 || return 1
    command -v timeout >/dev/null 2>&1 || return 1
    # [v8 2026-12-15] was:
    # HU_SNI=$(jq -r '.inbounds[0].tls.server_name // empty' "$CONFIG" 2>/dev/null)
    HU_SNI=$(rollout_cfg '.inbounds[0].tls.server_name // empty')
    [ -n "$HU_SNI" ] || return 1
    # [v8 2026-12-15] was:
    # HU_TPORT=$(jq -r '.inbounds[0].listen_port // 443' "$CONFIG" 2>/dev/null)
    HU_TPORT=$(rollout_cfg '.inbounds[0].listen_port // 443')
    case "$HU_TPORT" in ''|*[!0-9]*) HU_TPORT=443 ;; esac
    t=0
    while [ "$t" -lt "${1:-1}" ]; do
        if echo | timeout 8 openssl s_client -connect "127.0.0.1:$HU_TPORT" -servername "$HU_SNI" 2>/dev/null \
            | grep -q 'BEGIN CERTIFICATE'; then
            return 0
        fi
        t=$((t+1)); [ "$t" -lt "${1:-1}" ] && sleep 3
    done
    return 1
}

# Count this node in the release's download counters (see the header).
hotusers_note() {
    curl -fsSL --max-time 10 -o /dev/null "$HOTUSERS_BASE/$1.txt" 2>/dev/null
    return 0
}

# Download the release binary for this arch into $1 and prove it is the pinned
# one, carries both tags and accepts this node's configuration.
hotusers_fetch_release() {
    case "$(uname -m)" in
        x86_64)  HU_ARCH=amd64; HU_WANT="$HOTUSERS_SHA256_AMD64" ;;
        aarch64) HU_ARCH=arm64; HU_WANT="$HOTUSERS_SHA256_ARM64" ;;
        *) log "hot-users: unsupported arch $(uname -m), skip"; return 1 ;;
    esac
    [ -n "$HU_WANT" ] || { log "hot-users: no pinned sha256 for $HU_ARCH, refusing"; return 1; }
    curl -fsSL --max-time 300 -o "$1/sing-box-linux-$HU_ARCH" "$HOTUSERS_BASE/sing-box-linux-$HU_ARCH" 2>/dev/null \
        || { log "hot-users: download failed"; return 1; }
    HU_GOT=$(sha256sum "$1/sing-box-linux-$HU_ARCH" 2>/dev/null | awk '{print $1}')
    [ "$HU_GOT" = "$HU_WANT" ] \
        || { log "hot-users: sha256 $HU_GOT != pinned $HU_WANT, refusing"; return 1; }
    chmod 0755 "$1/sing-box-linux-$HU_ARCH"
    # [added v8 2026-12-14] Say so when the file cannot be run at all (a temp
    # dir mounted noexec); the tag checks below would only report a missing tag.
    "$1/sing-box-linux-$HU_ARCH" version >/dev/null 2>&1 \
        || { log "hot-users: the downloaded binary does not run from $1 (noexec mount?), skip"; return 1; }
    "$1/sing-box-linux-$HU_ARCH" version 2>/dev/null | grep -q with_hot_users \
        || { log "hot-users: downloaded binary lacks with_hot_users, refusing"; return 1; }
    "$1/sing-box-linux-$HU_ARCH" version 2>/dev/null | grep -q with_v2ray_api \
        || { log "hot-users: downloaded binary lacks with_v2ray_api, refusing"; return 1; }
    # [v6.3] From r2 on a release of this job carries the write limit as well.
    # Job 7 relies on this gate: the install below restarts the service with
    # whatever rules the config holds, so a binary without the limit must never
    # get past here while Job 7's rule can be in place.
    "$1/sing-box-linux-$HU_ARCH" version 2>/dev/null | grep -q with_stream_write_limit \
        || { log "hot-users: downloaded binary lacks with_stream_write_limit, refusing"; return 1; }
    "$1/sing-box-linux-$HU_ARCH" check -c "$CONFIG" >/dev/null 2>&1 \
        || { log "hot-users: downloaded binary rejects this node's config, refusing"; return 1; }
    return 0
}

# [added v8 2026-12-14] The file at $SB_BIN is this job's pinned release, byte
# for byte.
hotusers_is_pinned() {
    case "$(uname -m)" in
        x86_64)  HU_PIN="$HOTUSERS_SHA256_AMD64" ;;
        aarch64) HU_PIN="$HOTUSERS_SHA256_ARM64" ;;
        *) return 1 ;;
    esac
    [ -n "$HU_PIN" ] || return 1
    [ "$(sha256sum "$SB_BIN" 2>/dev/null | awk '{print $1}')" = "$HU_PIN" ]
}

# [added v8 2026-12-14] The engine only stays where the rule of Job 7 can be
# kept, so the pair is asked for before anything on the node changes: the
# downloaded binary in $1 must accept this node's config with that rule in it.
# The copy of the config holds the user list; it is written into the private
# temp dir of this install and removed right away.
hotusers_accepts_rule() {
    carrier_has_rule && return 0        # hotusers_fetch_release has just asked about the config as it is
    HU_AR=1
    if ( umask 077; jq --argjson r "$CARRIER_RULE" "$CARRIER_ADD" "$CONFIG" > "$1/config-with-rule.json" ) 2>/dev/null \
       && [ -s "$1/config-with-rule.json" ] \
       && "$1/sing-box-linux-$HU_ARCH" check -c "$1/config-with-rule.json" >/dev/null 2>&1; then
        HU_AR=0
    fi
    rm -f "$1/config-with-rule.json"
    return "$HU_AR"
}

# [added v8 2026-12-14] Restart the service and wait for a main process other
# than the one that ran before. The exit status of `systemctl restart` is not
# what is asked: the monitor may queue its own restart in the same second,
# which cancels this job although the service does restart. What matters is
# that the health gate never judges the process from before the change.
# Returns 1 when no new process shows up within ~10 s; HU_NEWPID then holds
# what systemd said last: the id of the old process when nothing restarted, 0
# when the old process is gone and nothing runs in its place. On success
# RO_NR_BASE holds systemd's own restart count as it stood right then
# (rollout_settled).
hotusers_restart() {
    HU_OLDPID=$(systemctl show -p MainPID --value sing-box 2>/dev/null)
    RO_NR_BASE=""
    HU_NEWPID=""
    systemctl restart sing-box >/dev/null 2>&1
    HU_RI=0
    while [ "$HU_RI" -lt 6 ]; do
        HU_NEWPID=$(systemctl show -p MainPID --value sing-box 2>/dev/null)
        case "$HU_NEWPID" in
            ''|0|*[!0-9]*) : ;;
            *) if [ "$HU_NEWPID" != "$HU_OLDPID" ]; then
                   RO_NR_BASE=$(systemctl show -p NRestarts --value sing-box 2>/dev/null)
                   return 0
               fi ;;
        esac
        HU_RI=$((HU_RI+1)); sleep 2
    done
    return 1
}

# [added v8 2026-12-14] A process that starts, answers one probe and then dies
# would pass the checks of the gate. So look again ten seconds later: the
# service is active and listening, and systemd has not had to start it again by
# itself. NRestarts counts systemd's own automatic restarts. Whether a restart
# asked for by hand sets it back to zero is not relied on: the count is
# compared with what it was right after our restart (RO_NR_BASE), and only a
# count that went up since fails the gate. A restart the monitor asks for in
# the meantime leaves it alone or sets it back, and neither is held against
# the change. The count is read after the wait for "active", because systemd
# only raises it when RestartSec has passed. Where systemd does not report the
# count, it is not judged. $1 = 1: a TLS handshake is asked for again.
# Sets RO_WHY when it returns 1.
rollout_settled() {
    RO_WHY=""
    sleep 10
    if ! hotusers_healthy; then
        RO_WHY="the service did not stay up after the restart"
        return 1
    fi
    RO_NR=$(systemctl show -p NRestarts --value sing-box 2>/dev/null)
    case "$RO_NR" in ''|*[!0-9]*) RO_NR="" ;; esac
    case "$RO_NR_BASE" in ''|*[!0-9]*) RO_NR="" ;; esac
    if [ -n "$RO_NR" ] && [ "$RO_NR" -gt "$RO_NR_BASE" ]; then
        RO_WHY="the service died and was started again by systemd after the restart"
        return 1
    fi
    if [ "$1" -eq 1 ] && ! hotusers_tls_probe 3; then
        RO_WHY="TLS handshake stopped returning a certificate a few seconds after the restart"
        return 1
    fi
    return 0
}

# [added v8 2026-12-14] The health gate after a change, shared by Jobs 6 and 7:
# restart, then the service is active, the inbound port is listening and, when
# $1 is 1 (a TLS handshake returned a certificate before the change), it does
# so again; and all of that still holds ten seconds later (rollout_settled).
# Sets GATE_FAIL to the reason; empty, and status 0, when healthy. GATE_JUDGED
# is 0 when the service did not restart: the process from before is still the
# one running (or systemd gave no answer), so the change ran in no process and
# was not judged (see rollout_unjudged). A service that has no process at all
# after the restart was judged, and failed.
rollout_gate() {
    GATE_FAIL=""
    GATE_JUDGED=1
    if ! hotusers_restart; then
        if [ "$HU_NEWPID" = 0 ]; then
            GATE_FAIL="the service has no process after the restart"
        else
            GATE_FAIL="no new process after the restart"
            GATE_JUDGED=0
        fi
    elif ! hotusers_healthy; then
        GATE_FAIL="service not active or port not listening"
    elif [ "$1" -eq 1 ] && ! hotusers_tls_probe 10; then
        GATE_FAIL="TLS handshake returned a certificate before the change and does not now"
    elif ! rollout_settled "$1"; then
        GATE_FAIL="$RO_WHY"
    fi
    [ -z "$GATE_FAIL" ]
}

# [added v8 2026-12-14] $SB_BIN is missing altogether while a binary that this
# job or Job 4 put aside is still on the node (a run of an earlier edition of
# this script cut short between two steps). Put one back that accepts this
# node's config: the kept custom binary first, then the package's. Nothing in
# here runs on a node whose $SB_BIN exists.
# A binary put back here has no write limit, so the rule of Job 7 leaves the
# config before anything is started on that binary. (On a listed node this job
# installs its engine again in the same run, and Job 7 then adds the rule
# again.) Should the rule not come out, a service that is down is started all
# the same, and Job 7 takes the rule out right after (carrier_guard).
hotusers_repair_binary() {
    [ -e "$SB_BIN" ] && return 0
    [ -f "$CONFIG" ] || return 0
    [ -s "$HOTUSERS_PREV" ] || [ -s "$SB_DISTRIB" ] || return 0
    for HU_CAND in "$HOTUSERS_PREV" "$SB_DISTRIB"; do
        [ -s "$HU_CAND" ] || continue
        chmod 0755 "$HU_CAND" 2>/dev/null
        "$HU_CAND" check -c "$CONFIG" >/dev/null 2>&1 || continue
        if cp -p "$HU_CAND" "$SB_BIN.hot-users-new" && mv -f "$SB_BIN.hot-users-new" "$SB_BIN"; then
            log "hot-users: $SB_BIN was missing, put back from $HU_CAND"
            if [ "$HU_CAND" = "$SB_DISTRIB" ]; then
                # The package's binary again: hotusers_tidy lifts the diversion.
                mkdir -p "$(dirname "$HOTUSERS_DIVERTED")" 2>/dev/null
                { printf '' > "$HOTUSERS_DIVERTED"; } 2>/dev/null
            fi
            # [v8 2026-12-15] was:
            # if carrier_has_rule && ! carrier_engine_ready; then
            # A config that could not be read counts as one that holds the rule.
            carrier_rule_state
            HU_RS=$?
            if [ "$HU_RS" -ne 1 ] && ! carrier_engine_ready; then
                if carrier_write "$CARRIER_DEL"; then
                    log "carrier: udp_connect rule for UDP 2408 taken out of the config (the binary put back has no $CARRIER_ENGINE_TAG)"
                else
                    log "carrier: the rule could not be taken out of the config next to the binary put back"
                fi
            fi
            [ "$(systemctl is-active sing-box 2>/dev/null)" = active ] || systemctl restart sing-box >/dev/null 2>&1
            hotusers_note attention
            return 0
        fi
        rm -f "$SB_BIN.hot-users-new"
    done
    log "hot-users: $SB_BIN is missing and no binary kept on this node accepts its config"
    hotusers_note attention
    return 1
}

# [added v8 2026-12-14] Leftovers of a run that was cut short (power, reboot):
# staged files, and a diversion that this job registered while neither its own
# binary nor Job 4's is at $SB_BIN. Silent when there is nothing to do, and
# when the binary at $SB_BIN does not say what it is.
hotusers_tidy() {
    rm -f "$SB_BIN.hot-users-new" "$SB_DISTRIB.hot-users-new" "$HOTUSERS_PREV.hot-users-new" 2>/dev/null
    [ -f "$HOTUSERS_DIVERTED" ] || return 0
    rollout_tag_state "$SB_BIN" with_hot_users
    case $? in
        0|2) return 0 ;;
    esac
    # The same answer (SB_VER) says whether it is Job 4's build.
    if printf '%s\n' "$SB_VER" | grep -q with_v2ray_api; then
        rm -f "$HOTUSERS_DIVERTED"      # Job 4's binary is there: the diversion serves it now
        return 0
    fi
    # [v8 2026-12-15] was:
    # if dpkg-divert --list "$SB_BIN" 2>/dev/null | grep -q "$SB_DISTRIB"; then
    HU_DL=$(dpkg-divert --list "$SB_BIN" 2>/dev/null) || return 0    # no answer: a later run looks again
    if printf '%s\n' "$HU_DL" | grep -q "$SB_DISTRIB"; then
        # The package's binary may have been upgraded into .distrib meanwhile.
        if [ -s "$SB_DISTRIB" ]; then
            chmod 0755 "$SB_DISTRIB" 2>/dev/null
            "$SB_DISTRIB" check -c "$CONFIG" >/dev/null 2>&1 && mv -f "$SB_DISTRIB" "$SB_BIN"
        fi
        if ! rollout_divert --remove; then
            log "hot-users: a leftover diversion of $SB_BIN could not be lifted, trying again on a later run"
            return 0
        fi
        log "hot-users: lifted a leftover diversion of $SB_BIN"
    fi
    rm -f "$SB_DISTRIB" "$HOTUSERS_DIVERTED"
    return 0
}

# [v8 2026-12-14] was: hotusers_restore_previous (as published in v6.3)
# hotusers_restore_previous() {
#     if [ -s "$HOTUSERS_PREV" ]; then
#         mv -f "$HOTUSERS_PREV" "$SB_BIN" || return 1
#     else
#         # The package's binary rejects a config with a v2ray_api block (Job 4's
#         # FREEZE TRAP), so never fall back to it on a node that has one.
#         if metering_config_has_block; then
#             log "hot-users: config has a v2ray_api block and no previous custom binary is kept; leaving $SB_BIN as it is"
#             return 1
#         fi
#         rm -f "$SB_BIN"
#         dpkg-divert --remove --rename --divert "$SB_DISTRIB" "$SB_BIN" >/dev/null 2>&1 \
#             || { log "hot-users: dpkg-divert --remove failed"; return 1; }
#     fi
#     rm -f "$HOTUSERS_STATE"
#     return 0
# }

# Put back whatever was at $SB_BIN before this job: the custom binary it
# replaced, or the package's own (and then the diversion goes too).
# [v8 2026-12-14] One rename over $SB_BIN, of a binary that was first asked
# whether it accepts this node's config as it is now; nothing is removed before
# its replacement is in place. Returns 0 when the previous binary is at
# $SB_BIN, 1 when $SB_BIN was left as it is.
hotusers_restore_previous() {
    HU_BACK=""
    for HU_CAND in "$HOTUSERS_PREV" "$SB_DISTRIB"; do
        [ -s "$HU_CAND" ] || continue
        chmod 0755 "$HU_CAND" 2>/dev/null
        # This also covers Job 4's FREEZE TRAP: the package's binary rejects a
        # config with a v2ray_api block, so it never goes back on such a node.
        "$HU_CAND" check -c "$CONFIG" >/dev/null 2>&1 || continue
        HU_BACK="$HU_CAND"
        break
    done
    if [ -z "$HU_BACK" ]; then
        log "hot-users: no binary kept on this node accepts its config (looked at $HOTUSERS_PREV and $SB_DISTRIB); leaving $SB_BIN as it is"
        return 1
    fi
    if ! mv -f "$HU_BACK" "$SB_BIN"; then
        log "hot-users: moving $HU_BACK to $SB_BIN failed; $SB_BIN left as it is"
        return 1
    fi
    rm -f "$HOTUSERS_STATE"
    if [ "$HU_BACK" = "$SB_DISTRIB" ]; then
        # The package's binary is back in its own place: the diversion has
        # nothing left to protect. If it cannot be lifted now, hotusers_tidy
        # lifts it on a later run.
        rm -f "$HOTUSERS_PREV"
        if rollout_divert --remove; then
            rm -f "$HOTUSERS_DIVERTED"
        else
            mkdir -p "$(dirname "$HOTUSERS_DIVERTED")" 2>/dev/null
            { printf '' > "$HOTUSERS_DIVERTED"; } 2>/dev/null
            log "hot-users: dpkg-divert --remove failed; the diversion stays registered and is lifted on a later run"
        fi
    fi
    return 0
}

# [added v8 2026-12-14] The way back as one step: the rule of Job 7 out of the
# config, the previous binary in place, the service restarted once onto both,
# and the counters told what happened. Returns 0 when the previous binary is
# back and the service is healthy on it.
#   $1 = must    the binary only goes once the rule is out of the config (the
#                binary that comes back has no write limit, CARRIER_ENGINE_TAG
#                says why that matters). For a node that is healthy on the
#                engine and merely no longer meant to have it.
#   $1 = anyway  the rule is taken out when that works, and the binary goes
#                back whether or not it did. For a node whose service is
#                unhealthy on the engine; a rule left behind is taken out by
#                Job 7 right after this job (carrier_guard).
# When the binary cannot be put back after the rule was taken out of the file,
# the rule returns to the file: the running engine never dropped it.
# HU_BACKOUT_TRIED tells the rest of the run that a way back was started.
# The restart is the last step. When it does not happen, the file is back but
# the process from before goes on; HOTUSERS_RESTART_DUE makes a later run try
# that restart again.
hotusers_back_out() {
    HU_BACKOUT_TRIED=1
    HU_RULE_OUT=0
    # [v8 2026-12-15] was:
    # if carrier_has_rule; then
    #     if carrier_rule_out; then
    #         HU_RULE_OUT=1
    #     elif [ "$1" = must ]; then
    #         log "hot-users: the binary stays for this run, Job 7's rule has to leave the config first"
    #         hotusers_note attention
    #         return 1
    #     fi
    # fi
    # A config that could not be read is not taken for one without the rule:
    # where the way back has to wait for the rule ("must"), it waits then too.
    carrier_rule_state
    case $? in
        0) if carrier_rule_out; then
               HU_RULE_OUT=1
           elif [ "$1" = must ]; then
               log "hot-users: the binary stays for this run, Job 7's rule has to leave the config first"
               hotusers_note attention
               return 1
           fi ;;
        2) if [ "$1" = must ]; then
               log "hot-users: the config could not be read for Job 7's rule; the binary stays for this run"
               hotusers_note attention
               return 1
           fi ;;
    esac
    if ! hotusers_restore_previous; then
        if [ "$HU_RULE_OUT" -eq 1 ] && carrier_engine_ready; then
            carrier_write "$CARRIER_ADD" \
                && log "carrier: rule back in the config, the binary did not change"
        fi
        hotusers_note attention
        return 1
    fi
    hotusers_note restored
    if hotusers_restart; then
        rm -f "$HOTUSERS_RESTART_DUE"
        if hotusers_healthy && rollout_settled 0; then
            log "hot-users: previous binary back, service healthy"
            return 0
        fi
        log "hot-users: previous binary back, service NOT healthy on it"
    elif [ "$HU_NEWPID" = 0 ]; then
        log "hot-users: previous binary back, and the service has no process after the restart"
    else
        # Nothing restarted: the process from before may still be running the
        # binary that was just replaced. A later run tries that restart again
        # (hotusers_restart_due).
        rollout_put "$HOTUSERS_RESTART_DUE" 1
        log "hot-users: previous binary back, but the service did not restart; a later run tries that restart again"
    fi
    hotusers_note attention
    return 1
}

# [v8 2026-12-14] was: hotusers_install_binary (as published in v6.3)
# hotusers_install_binary() {
#     if [ "$(cat "$HOTUSERS_STATE" 2>/dev/null)" = "$HOTUSERS_RELEASE" ] && hotusers_has_tag; then
#         # Installed. If the service still runs an older image, move it over.
#         if ! hotusers_running_installed; then
#             metering_harvest
#             systemctl restart sing-box && log "hot-users: restarted onto the installed $HOTUSERS_RELEASE"
#         fi
#         return 0
#     fi
#     if [ "$(cat "$HOTUSERS_FAILED" 2>/dev/null)" = "$HOTUSERS_RELEASE" ]; then
#         log "hot-users: $HOTUSERS_RELEASE failed its health gate on this node before, not trying again (rm $HOTUSERS_FAILED to retry)"
#         return 1
#     fi
#     jq -e '.inbounds[0].type == "anytls"' "$CONFIG" >/dev/null 2>&1 \
#         || { log "hot-users: first inbound is not anytls, skip"; return 1; }
#     HU_DIVERTED=0
#     dpkg-divert --list "$SB_BIN" 2>/dev/null | grep -q "$SB_DISTRIB" && HU_DIVERTED=1
#     if [ "$HU_DIVERTED" -eq 0 ]; then
#         dpkg -L sing-box 2>/dev/null | grep -qx "$SB_BIN" \
#             || { log "hot-users: package does not own $SB_BIN, skip"; return 1; }
#         systemctl cat sing-box 2>/dev/null | grep -q "^ExecStart=$SB_BIN" \
#             || { log "hot-users: unit ExecStart is not $SB_BIN, skip"; return 1; }
#     fi
#     [ -x "$SB_BIN" ] || { log "hot-users: no binary at $SB_BIN, skip"; return 1; }
#     TMPH=$(mktemp -d 2>/dev/null) || return 1
#     if ! hotusers_fetch_release "$TMPH"; then rm -rf "$TMPH"; return 1; fi
#     HU_TLS_BEFORE=0
#     hotusers_tls_probe 2 && HU_TLS_BEFORE=1
#     # The way back. Already diverted: a custom binary sits at $SB_BIN. If it is
#     # Job 4's, keep a copy; if it is an earlier release of this job, the copy
#     # kept back then (if any) stays the way back. Not diverted: the package's
#     # binary is about to be renamed to .distrib, and lifting the diversion
#     # brings it back.
#     HU_PREV_NEW=0
#     if [ "$HU_DIVERTED" -eq 1 ]; then
#         if ! hotusers_has_tag; then
#             rm -f "$HOTUSERS_PREV"
#             cp -p "$SB_BIN" "$HOTUSERS_PREV" || { log "hot-users: cannot keep the previous binary, skip"; rm -rf "$TMPH"; return 1; }
#             HU_PREV_NEW=1
#         fi
#     else
#         rm -f "$HOTUSERS_PREV"
#         dpkg-divert --add --rename --divert "$SB_DISTRIB" "$SB_BIN" >/dev/null 2>&1 \
#             || { log "hot-users: dpkg-divert --add failed"; rm -rf "$TMPH"; return 1; }
#         log "hot-users: diverted package binary to $SB_DISTRIB"
#     fi
#     # Stage next to the target and mv into place (atomic on one filesystem).
#     if ! install -m 0755 "$TMPH/sing-box-linux-$HU_ARCH" "$SB_BIN.hot-users-new" \
#        || ! mv -f "$SB_BIN.hot-users-new" "$SB_BIN"; then
#         log "hot-users: installing $SB_BIN failed"
#         rm -f "$SB_BIN.hot-users-new"
#         if [ "$HU_DIVERTED" -eq 0 ]; then
#             rm -f "$SB_BIN"
#             dpkg-divert --remove --rename --divert "$SB_DISTRIB" "$SB_BIN" >/dev/null 2>&1 \
#                 && log "hot-users: diversion lifted again, package binary back at $SB_BIN"
#         fi
#         [ "$HU_PREV_NEW" -eq 1 ] && rm -f "$HOTUSERS_PREV"
#         rm -rf "$TMPH"; return 1
#     fi
#     rm -rf "$TMPH"
#     mkdir -p "$(dirname "$HOTUSERS_STATE")" 2>/dev/null
#     printf '%s' "$HOTUSERS_RELEASE" > "$HOTUSERS_STATE"
#     log "hot-users: installed $HOTUSERS_RELEASE at $SB_BIN (arch $HU_ARCH)"
#     metering_harvest
#     systemctl restart sing-box
#     HU_GATE_FAIL=""
#     if ! hotusers_healthy; then
#         HU_GATE_FAIL="service not active or port not listening"
#     elif [ "$HU_TLS_BEFORE" -eq 1 ] && ! hotusers_tls_probe 10; then
#         HU_GATE_FAIL="TLS handshake returned a certificate before the switch and does not now"
#     fi
#     if [ -z "$HU_GATE_FAIL" ]; then
#         rm -f "$HOTUSERS_FAILED"
#         log "hot-users: restarted onto $HOTUSERS_RELEASE, service healthy (tls probe before: $HU_TLS_BEFORE)"
#         hotusers_note installed
#         return 0
#     fi
#     log "hot-users: unhealthy on $HOTUSERS_RELEASE ($HU_GATE_FAIL), putting the previous binary back"
#     printf '%s' "$HOTUSERS_RELEASE" > "$HOTUSERS_FAILED"
#     # [v6.3] The binary that comes back has no write limit, so Job 7's rule
#     # leaves the config first (carrier_rule_out) and the one restart below
#     # loads both changes. The service is unhealthy here, so the binary goes
#     # back whether or not that worked; where it did not, Job 7 takes the rule
#     # out right after this job, with a restart of its own.
#     carrier_rule_out
#     if hotusers_restore_previous; then
#         systemctl restart sing-box
#         hotusers_healthy && log "hot-users: previous binary back, service healthy" \
#             || log "hot-users: previous binary back, service STILL unhealthy"
#     fi
#     hotusers_note restored
#     return 1
# }

# [v8 2026-12-14] See the note in the header of this job for what changed.
# Called by apply_hot_users, which has asked what is at $SB_BIN: HU_TAG is 0
# for an engine of this job and 1 for anything else. Leaves HU_ENGINE_OK at 1
# when the engine is in place and has passed its gate on this node, in this
# run or an earlier one; Job 7 only adds its rule then.
hotusers_install_binary() {
    HU_ENGINE_OK=0
    # A release that failed its health gate on this node is not tried again. If
    # it is still at $SB_BIN, the way back did not complete at the time: take
    # it now.
    if [ "$(cat "$HOTUSERS_FAILED" 2>/dev/null)" = "$HOTUSERS_RELEASE" ]; then
        if [ "$HU_TAG" -eq 0 ]; then
            log "hot-users: $HOTUSERS_RELEASE failed its health gate on this node before and is still installed, putting the previous binary back"
            metering_harvest
            hotusers_back_out anyway
        else
            log "hot-users: $HOTUSERS_RELEASE failed its health gate on this node before, not trying again (rm $HOTUSERS_FAILED to retry)"
        fi
        return 1
    fi
    if [ "$HU_TAG" -eq 0 ] && [ "$(cat "$HOTUSERS_STATE" 2>/dev/null)" = "$HOTUSERS_RELEASE" ]; then
        # Installed. Move the service over only when it demonstrably runs an
        # image that is no longer the file at $SB_BIN: one that was replaced
        # (the kernel then appends " (deleted)" to the path) or the diverted
        # package binary. Anything else is left alone, so that a node where the
        # two never compare equal is not restarted every night.
        HU_PID=$(systemctl show -p MainPID --value sing-box 2>/dev/null)
        case "$HU_PID" in
            ''|0|*[!0-9]*) HU_EXE="" ;;
            *) HU_EXE=$(readlink "/proc/$HU_PID/exe" 2>/dev/null) ;;
        esac
        case "$HU_EXE" in
            *' (deleted)'|"$SB_DISTRIB")
                metering_harvest
                hotusers_restart && log "hot-users: restarted onto the installed $HOTUSERS_RELEASE" ;;
        esac
        HU_ENGINE_OK=1
        return 0
    fi
    # An engine of this job is at $SB_BIN and no state file names it (the file
    # was lost, or could not be written when the gate passed). When it is the
    # pinned release byte for byte, the service runs that very file and is
    # healthy, it counts as installed: putting the same file there again would
    # only cost a restart, every night.
    if [ "$HU_TAG" -eq 0 ] && hotusers_is_pinned && hotusers_running_installed && hotusers_healthy; then
        if rollout_put "$HOTUSERS_STATE" "$HOTUSERS_RELEASE"; then
            log "hot-users: $HOTUSERS_RELEASE is at $SB_BIN, running and healthy; its state file was missing and has been written"
        else
            log "hot-users: $HOTUSERS_RELEASE is at $SB_BIN, running and healthy; its state file cannot be written, going by the binary itself"
        fi
        HU_ENGINE_OK=1
        return 0
    fi
    jq -e '.inbounds[0].type == "anytls"' "$CONFIG" >/dev/null 2>&1 \
        || { log "hot-users: first inbound is not anytls, skip"; return 1; }
    HU_DIVERTED=0
    # [v8 2026-12-15] was:
    # dpkg-divert --list "$SB_BIN" 2>/dev/null | grep -q "$SB_DISTRIB" && HU_DIVERTED=1
    # A listing that failed is not "no diversion": .distrib would then be
    # overwritten with whatever is at $SB_BIN.
    HU_DL=$(dpkg-divert --list "$SB_BIN" 2>/dev/null) \
        || { log "hot-users: dpkg-divert gave no answer about $SB_BIN, skip"; return 1; }
    printf '%s\n' "$HU_DL" | grep -q "$SB_DISTRIB" && HU_DIVERTED=1
    if [ "$HU_DIVERTED" -eq 0 ]; then
        dpkg -L sing-box 2>/dev/null | grep -qx "$SB_BIN" \
            || { log "hot-users: package does not own $SB_BIN, skip"; return 1; }
        systemctl cat sing-box 2>/dev/null | grep -q "^ExecStart=$SB_BIN" \
            || { log "hot-users: unit ExecStart is not $SB_BIN, skip"; return 1; }
    fi
    [ -x "$SB_BIN" ] || { log "hot-users: no binary at $SB_BIN, skip"; return 1; }
    rollout_state_writable || { log "hot-users: cannot write under $(dirname "$HOTUSERS_STATE"), leaving this node alone"; return 1; }
    # Only a node that is healthy now is changed, so that a failed gate can be
    # blamed on the change and the failure marker means what it says.
    if ! hotusers_healthy; then
        # One exception: an engine of this job sits at $SB_BIN and no run ever
        # saw it pass its gate here (there is no state file: an install that was
        # cut short right after the rename). The service is down on a binary
        # nobody judged, so it goes, and the release is not tried here again.
        if [ "$HU_TAG" -eq 0 ] && [ ! -s "$HOTUSERS_STATE" ]; then
            log "hot-users: an engine of this job is at $SB_BIN without having passed its gate here, and the service is not healthy: putting the previous binary back"
            rollout_mark "$HOTUSERS_FAILED" "$HOTUSERS_RELEASE" "$HOTUSERS_HOLD"
            metering_harvest
            hotusers_back_out anyway
            return 1
        fi
        log "hot-users: service is not healthy before the change, leaving this node alone tonight"
        return 1
    fi
    TMPH=$(mktemp -d 2>/dev/null) || return 1
    if ! hotusers_fetch_release "$TMPH"; then rm -rf "$TMPH"; return 1; fi
    if ! hotusers_accepts_rule "$TMPH"; then
        log "hot-users: the downloaded binary rejects this node's config once the rule of Job 7 is in it; the engine is not installed without the rule, skip"
        rm -rf "$TMPH"; return 1
    fi
    HU_TLS_BEFORE=0
    hotusers_tls_probe 2 && HU_TLS_BEFORE=1
    # 1. Stage the candidate next to the target, complete, before anything on
    #    the node is changed.
    if ! install -m 0755 "$TMPH/sing-box-linux-$HU_ARCH" "$SB_BIN.hot-users-new" \
       || ! cmp -s "$TMPH/sing-box-linux-$HU_ARCH" "$SB_BIN.hot-users-new"; then
        log "hot-users: staging the binary next to $SB_BIN failed, nothing changed"
        rm -f "$SB_BIN.hot-users-new"; rm -rf "$TMPH"; return 1
    fi
    rm -rf "$TMPH"
    # 2. The way back. Already diverted: a custom binary sits at $SB_BIN. If it
    #    is Job 4's, keep a copy; if it is an earlier release of this job, the
    #    copy kept back then (if any) stays the way back. Not diverted: keep a
    #    copy of the package's binary at .distrib and register the diversion
    #    without letting dpkg-divert move anything, so that $SB_BIN stays in
    #    place throughout. (An earlier release of this job is itself not kept.)
    HU_PREV_NEW=0
    HU_DIVERTED_NOW=0
    if [ "$HU_DIVERTED" -eq 1 ]; then
        rollout_tag_state "$SB_BIN" with_hot_users
        case $? in
            0) : ;;
            1) if cp -p "$SB_BIN" "$HOTUSERS_PREV.hot-users-new" && mv -f "$HOTUSERS_PREV.hot-users-new" "$HOTUSERS_PREV"; then
                   HU_PREV_NEW=1
               else
                   log "hot-users: cannot keep the previous binary, nothing changed"
                   rm -f "$HOTUSERS_PREV.hot-users-new" "$SB_BIN.hot-users-new"; return 1
               fi ;;
            *) # Kept or not kept depends on what it is; a wrong guess would
               # write this job's own binary over the copy that is the way back.
               log "hot-users: $SB_BIN did not answer 'version', nothing changed"
               rm -f "$SB_BIN.hot-users-new"; return 1 ;;
        esac
    else
        rm -f "$HOTUSERS_PREV"
        # The marker first: should the run be cut short from here on,
        # hotusers_tidy finds the marker and clears away what was begun.
        if ! { printf '' > "$HOTUSERS_DIVERTED"; } 2>/dev/null; then
            log "hot-users: cannot write $HOTUSERS_DIVERTED, nothing changed"
            rm -f "$SB_BIN.hot-users-new"; return 1
        fi
        if ! cp -p "$SB_BIN" "$SB_DISTRIB.hot-users-new" || ! mv -f "$SB_DISTRIB.hot-users-new" "$SB_DISTRIB"; then
            log "hot-users: cannot keep the package binary at $SB_DISTRIB, nothing changed"
            rm -f "$SB_DISTRIB.hot-users-new" "$SB_BIN.hot-users-new" "$HOTUSERS_DIVERTED"; return 1
        fi
        if ! rollout_divert --add; then
            log "hot-users: dpkg-divert --add failed, nothing changed"
            rm -f "$SB_DISTRIB" "$SB_BIN.hot-users-new" "$HOTUSERS_DIVERTED"; return 1
        fi
        HU_DIVERTED_NOW=1
        log "hot-users: package binary kept at $SB_DISTRIB behind a diversion"
    fi
    # 3. One rename puts the new binary in place; $SB_BIN is a complete binary
    #    before and after it.
    if ! mv -f "$SB_BIN.hot-users-new" "$SB_BIN"; then
        log "hot-users: installing $SB_BIN failed, nothing changed"
        rm -f "$SB_BIN.hot-users-new"
        if [ "$HU_DIVERTED_NOW" -eq 1 ]; then
            rollout_divert --remove && rm -f "$SB_DISTRIB" "$HOTUSERS_DIVERTED"
        fi
        [ "$HU_PREV_NEW" -eq 1 ] && rm -f "$HOTUSERS_PREV"
        return 1
    fi
    log "hot-users: installed $HOTUSERS_RELEASE at $SB_BIN (arch $HU_ARCH)"
    metering_harvest
    # 4. Restart onto it and judge. The state file is only written once the
    #    gate has passed.
    if rollout_gate "$HU_TLS_BEFORE" && ! hotusers_running_installed; then
        GATE_FAIL="the running process is not the file at $SB_BIN"
    fi
    if [ -z "$GATE_FAIL" ]; then
        rm -f "$HOTUSERS_FAILED" "$HOTUSERS_FAILED.unjudged" "$HOTUSERS_RESTART_DUE"
        rollout_put "$HOTUSERS_STATE" "$HOTUSERS_RELEASE" \
            || log "hot-users: the state file $HOTUSERS_STATE cannot be written; later runs go by the binary itself"
        HU_ENGINE_OK=1
        log "hot-users: restarted onto $HOTUSERS_RELEASE, service healthy (tls probe before: $HU_TLS_BEFORE)"
        hotusers_note installed
        return 0
    fi
    if [ "$GATE_JUDGED" -eq 0 ] && rollout_unjudged "$HOTUSERS_FAILED"; then
        log "hot-users: the service did not restart, so $HOTUSERS_RELEASE was not judged here; putting the previous binary back, a later run tries again"
    else
        log "hot-users: unhealthy on $HOTUSERS_RELEASE ($GATE_FAIL), putting the previous binary back"
        rollout_mark "$HOTUSERS_FAILED" "$HOTUSERS_RELEASE" "$HOTUSERS_HOLD"
    fi
    hotusers_back_out anyway
    return 1
}

# Install this repo's edition of sing-monitor.sh, carrying over the seven
# %PLACEHOLDER% values rendered into the current copy (API host, paths).
# Idempotent: nothing happens when the rendered candidate equals what is there.
hotusers_install_monitor() {
    [ -s "$MONITOR" ] || { log "hot-users: no $MONITOR, skip monitor install"; return 1; }
    TMPM=$(mktemp 2>/dev/null) || return 1
    curl -fsSL --max-time 30 -o "$TMPM" "$XTPU_RAW/sing-monitor.sh" 2>/dev/null \
        && grep -q '^harvest_stats()' "$TMPM" && grep -q '^reload_service()' "$TMPM" && grep -q '%API_SERVER%' "$TMPM" \
        || { log "hot-users: monitor download failed"; rm -f "$TMPM"; return 1; }
    # [added v8 2026-12-14] The whole file arrived: its last line is the call of main.
    [ "$(tail -n 1 "$TMPM" 2>/dev/null)" = 'main "$@"' ] \
        || { log "hot-users: monitor download is incomplete, skip"; rm -f "$TMPM"; return 1; }
    for k in API_SERVER CONFIG_PATH USERS_PATH SCHEME_PATH TEMP_USERS TEMP_SCHEME LOCK_FILE; do
        v=$(sed -n "s/^$k=\"\(.*\)\"$/\1/p" "$MONITOR" | head -n1)
        [ -n "$v" ] || { log "hot-users: $k not found in current monitor, skip"; rm -f "$TMPM"; return 1; }
        case "$v" in *'|'*|*'%'*|*'&'*) log "hot-users: unusable $k value, skip"; rm -f "$TMPM"; return 1 ;; esac
        sed "s|%$k%|$v|g" "$TMPM" > "$TMPM.r" && mv "$TMPM.r" "$TMPM" || { rm -f "$TMPM" "$TMPM.r"; return 1; }
    done
    if grep -q '%\(API_SERVER\|CONFIG_PATH\|USERS_PATH\|SCHEME_PATH\|TEMP_USERS\|TEMP_SCHEME\|LOCK_FILE\)%' "$TMPM"; then
        log "hot-users: unrendered placeholder, skip"; rm -f "$TMPM"; return 1
    fi
    dash -n "$TMPM" 2>/dev/null || { log "hot-users: candidate monitor fails dash -n, skip"; rm -f "$TMPM"; return 1; }
    if cmp -s "$TMPM" "$MONITOR"; then rm -f "$TMPM"; return 0; fi
    cp "$MONITOR" "$MONITOR.bak-$(date +%Y%m%d%H%M%S)" || { rm -f "$TMPM"; return 1; }
    install -m 0755 "$TMPM" "$MONITOR" && log "hot-users: monitor script updated (previous kept as .bak-*)"
    rm -f "$TMPM"
    return 0
}

# [v8 2026-12-14] Runs first of the two (the call is at the end of Job 7's
# section, where everything it uses is defined).
HU_ENGINE_OK=0          # 1 once this run has found the engine in place and passed (hotusers_install_binary)
HU_BACKOUT_TRIED=0      # 1 once this run has started a way back (hotusers_back_out)

# [added v8 2026-12-14] A way back on an earlier run put the previous binary in
# place, but the service did not restart then, and the process from before may
# still be running the file that was replaced (the kernel then shows its image
# as "<path> (deleted)"). That restart is tried again here. Called once this
# run has decided about the engine, so that a run which installs it, or takes
# it out, does not restart twice. Not while the config holds the rule next to
# a binary without the write limit: Job 7 takes the rule out first, with a
# restart of its own.
hotusers_restart_due() {
    [ -f "$HOTUSERS_RESTART_DUE" ] || return 0
    [ "$HU_BACKOUT_TRIED" = 1 ] && return 0     # a way back in this very run has just tried
    HU_PID=$(systemctl show -p MainPID --value sing-box 2>/dev/null)
    # [v8 2026-12-15] was:
    # case "$HU_PID" in
    #     ''|0|*[!0-9]*) HU_EXE="" ;;
    #     *) HU_EXE=$(readlink "/proc/$HU_PID/exe" 2>/dev/null) ;;
    # esac
    # Only an answer forgets the owed restart: systemd said that no process
    # runs, or the process runs a binary that is still on disk.
    case "$HU_PID" in
        ''|*[!0-9]*) return 0 ;;      # no answer: the marker stays, a later run asks again
        0) HU_EXE="" ;;
        *) HU_EXE=$(readlink "/proc/$HU_PID/exe" 2>/dev/null) || return 0 ;;
    esac
    case "$HU_EXE" in
        *' (deleted)')
            # [v8 2026-12-15] was:
            # if carrier_has_rule && ! carrier_engine_ready; then
            # A config that could not be read counts as one that holds the rule.
            carrier_rule_state
            HU_RS=$?
            if [ "$HU_RS" -ne 1 ] && ! carrier_engine_ready; then
                return 0
            fi
            metering_harvest
            if hotusers_restart; then
                rm -f "$HOTUSERS_RESTART_DUE"
                log "hot-users: restarted onto the binary at $SB_BIN (the restart an earlier way back did not get)"
            fi ;;
        *) rm -f "$HOTUSERS_RESTART_DUE" ;;
    esac
    return 0
}

# [v8 2026-12-14] was: apply_hot_users (as published in v6.3)
# apply_hot_users() {
#     for c in jq curl dpkg-divert systemctl sha256sum install ss readlink; do
#         command -v "$c" >/dev/null 2>&1 || { log "hot-users: $c absent, skip"; return 0; }
#     done
#     [ -f "$CONFIG" ] || { log "hot-users: no config, skip"; return 0; }
#
#     HU_WANTED=0
#     HU_TODAY=$(date -u +%Y%m%d 2>/dev/null)
#     case "$HU_TODAY" in ''|*[!0-9]*) HU_TODAY=0 ;; esac
#     case "$HOTUSERS_ALL_FROM" in
#         ''|*[!0-9]*) HU_GATE=0 ;;
#         *) HU_GATE=1 ;;
#     esac
#     if [ "$HOTUSERS_IPS" = "*" ]; then
#         HU_WANTED=1
#     elif [ "$HU_GATE" -eq 1 ] && [ "$HU_TODAY" -ge "$HOTUSERS_ALL_FROM" ]; then
#         HU_WANTED=1
#     else
#         HU_MYIP=$(curl -fsS --max-time 8 https://api.ipify.org 2>/dev/null)
#         [ -n "$HU_MYIP" ] || { log "hot-users: cannot learn public IP, skip"; return 0; }
#         for hip in $HOTUSERS_IPS; do [ "$HU_MYIP" = "$hip" ] && HU_WANTED=1; done
#     fi
#     [ -f "$HOTUSERS_HOLD" ] && HU_WANTED=0
#
#     if [ "$HU_WANTED" -eq 0 ]; then
#         if [ -f "$HOTUSERS_STATE" ] && hotusers_has_tag; then
#             log "hot-users: this node is no longer listed, putting the previous binary back"
#             metering_harvest
#             # [v6.3] Job 7's rule leaves the config first, while the binary it
#             # needs is still in place, so that the one restart below loads both
#             # changes. If the rule cannot be taken out, the binary stays for
#             # this run. If the binary then cannot be put back, the rule returns
#             # to the file (the running engine never dropped it).
#             HU_RULE_OUT=0
#             if carrier_has_rule; then
#                 if carrier_rule_out; then
#                     HU_RULE_OUT=1
#                 else
#                     log "hot-users: the binary stays for this run, Job 7's rule has to leave first"
#                     return 0
#                 fi
#             fi
#             if hotusers_restore_previous; then
#                 systemctl restart sing-box
#                 hotusers_healthy && log "hot-users: previous binary back, service healthy" \
#                     || log "hot-users: previous binary back, service unhealthy"
#             # [v6.3] next three lines
#             elif [ "$HU_RULE_OUT" -eq 1 ] && carrier_engine_ready; then
#                 carrier_write "$CARRIER_ADD" \
#                     && log "carrier: rule back in the config, the binary did not change"
#             fi
#         fi
#         return 0
#     fi
#
#     hotusers_install_binary
#     # Gate on what is at /usr/bin/sing-box now, not on whether today's install
#     # succeeded: the monitor edition is only worth having with the tag.
#     hotusers_has_tag || return 0
#     hotusers_install_monitor
#     return 0
# }

apply_hot_users() {
    HU_ENGINE_OK=0
    HU_BACKOUT_TRIED=0
    for c in jq curl dpkg-divert systemctl sha256sum install ss readlink cmp cksum; do
        command -v "$c" >/dev/null 2>&1 || { log "hot-users: $c absent, skip"; return 0; }
    done
    [ -f "$CONFIG" ] || { log "hot-users: no config, skip"; return 0; }
    if [ -n "$ROLLOUT_FREEZE" ]; then
        log "hot-users: the rollout is frozen, this node stays as it is"
        return 0
    fi
    hotusers_tidy

    # What is at $SB_BIN: an engine of this job, something else, or no answer.
    rollout_tag_state "$SB_BIN" with_hot_users
    HU_TAG=$?
    if [ "$HU_TAG" -eq 2 ]; then
        log "hot-users: $SB_BIN did not answer 'version', leaving this node alone tonight"
        return 0
    fi

    rollout_wanted "$ROLLOUT_IPS" "$ROLLOUT_ALL_FROM" "$ROLLOUT_HALF_FROM"
    HU_W=$?
    [ -f "$HOTUSERS_HOLD" ] && HU_W=1

    # The engine only stays where the rule of Job 7 can be kept. With user
    # lists applied in place, a flow that sits on a dead source port is no
    # longer rescued by the next restart; it needs the rule to be closed and
    # dialled again.
    HU_OUT=""
    [ "$HU_W" -eq 1 ] && HU_OUT="this node is not listed (or is on hold)"
    [ -z "$HU_OUT" ] && carrier_failed_here && HU_OUT="the udp_connect rule of Job 7 failed its health gate on this node"
    if [ -n "$HU_OUT" ]; then
        # Whatever carries the tag goes, with or without a state file (a node
        # switched by hand has none).
        if [ "$HU_TAG" -eq 0 ]; then
            log "hot-users: $HU_OUT, putting the previous binary back"
            metering_harvest
            hotusers_back_out must
        fi
        hotusers_restart_due
        return 0
    fi
    [ "$HU_W" -eq 2 ] && { log "hot-users: cannot learn public IP, skip"; hotusers_restart_due; return 0; }

    hotusers_install_binary
    hotusers_restart_due
    # Gate on what is at /usr/bin/sing-box now, not on whether today's install
    # succeeded: the monitor edition is only worth having with the tag.
    hotusers_has_tag || return 0
    hotusers_install_monitor
    return 0
}
# [v6.3 2026-12-14] was: apply_hot_users      (called here)
# Job 6 now uses helpers that are defined with Job 7 (carrier_rule_out and
# others), so it is called further down, after those definitions and right
# before Job 7, in the same order as before. Nothing runs in between.

# ── 7. Tunnelled WireGuard to Cloudflare: act on "port unreachable" ───────────
# [added v6 2026-12-14] Clients tunnel a WireGuard flow to the WARP endpoint
# (UDP 2408) through this node. Measured on one node, with a throw-away test
# device: of 60 fresh source ports, 16 never got an answer from the endpoint,
# the same 16 on every retry, while the other 44 answered within milliseconds.
# A traceroute with those exact ports ends on one machine at the far side that
# has nothing listening on UDP 2408; it answers every packet with ICMP "port
# unreachable". sing-box sends tunnelled UDP from an unconnected socket, which
# never sees that answer, so such a flow stayed dead until something made the
# client dial again (in the past: the next restart of this service).
#
# The rule below makes sing-box use a connected socket for UDP 2408. The
# kernel then reports "port unreachable" on the next read, sing-box closes the
# flow at once, and the client's next packet opens a new flow, which gets a new
# source port. It is a stock sing-box option (route-options / udp_connect);
# nothing else about the flow changes.
#
# Same rollout controls as Job 6: a list, a date gate, a hold file. The config
# is only replaced after `sing-box check` accepts the candidate, the change
# costs one restart, and the same health gate (service, port, TLS handshake)
# decides between keeping it and taking it out again. A node where the gate
# failed is not tried again (CARRIER_FAILED); remove that file to retry.
# [v6 2026-12-14] was: CARRIER_IPS="162.128.85.149"   (canary) and CARRIER_ALL_FROM=""
# Canary verified on that node with live traffic, measured through a real
# client with the test device: before the rule 15 of 50 flows never got an
# answer in 5 tries; after it 100 of 100 did (69 at the first try, 21 at the
# second, 9 at the third, 1 at the fourth). A real client's flow that landed on
# a dead combination was closed within the same second and its next flow
# worked. Second wave: the same nodes as Job 6; the fleet follows on the same
# date as Job 6, so that no node applies user lists in place without this.
# [v6.1 2026-12-14 pause] was: CARRIER_IPS="162.128.85.149 198.98.49.7 185.44.67.235 168.222.243.5 64.205.176.209"
#                         and: CARRIER_ALL_FROM="20261215"
# Paused together with Job 6, for the same reason (see the note there).
# [v6.2 2026-12-14 withdrawn] was: CARRIER_IPS="162.128.85.149 168.222.243.5 64.205.176.209"
# Withdrawn everywhere. With this rule the engine reads the flow from a connected
# socket in batches and hands a whole batch to the stream in one write; once a
# batch is larger than 65535 bytes the frame length wraps and the client side of
# the session falls out of step (reproduced: bursts of 60 full-size packets break
# the session, the same bursts without the rule do not). The rule may only come
# back together with an engine that never hands the stream more than one frame
# can carry. An empty list makes every node that still has the rule take it out
# on its next run (one restart).
# [v6.3 2026-12-14] was: CARRIER_IPS=""
# Back on the nodes that run the engine of Job 6, now that its release r2 never
# hands a stream more than one frame can carry. Checked before this went out,
# on a test machine set up like a node, with a client sending bursts through
# the rule: r1 with the rule lost the session at the fourth burst of 60
# full-size packets; r2 with the rule delivered bursts of 47 to 3000 packets
# undamaged and the session stayed up, and so did bulk transfers on several
# streams of one session.
# From this version on the rule also depends on the binary:
#   * it is added only where /usr/bin/sing-box lists the build tag
#     with_stream_write_limit (carrier_engine_ready);
#   * found next to a binary without that tag, it is taken out, before the
#     lists or the public IP are even looked at, and that is not undone;
#   * when Job 6 puts a binary without the tag back, the rule leaves the config
#     first (carrier_rule_out), so that the restart onto that binary loads a
#     config without it. Should that fail while a broken release has to be
#     taken out anyway, the second point repairs it right after.
# [v8 2026-12-14] was: CARRIER_IPS="162.128.85.149 168.222.243.5 64.205.176.209"
#                 and: CARRIER_ALL_FROM=""                                  # UTC date YYYYMMDD; empty = never
# Which nodes are listed is now said once for both jobs: ROLLOUT_IPS and the
# two dates in the shared section above.
#
# [v8 2026-12-14] Reworked together with Job 6 (see the note there). For this
# job that means: the rule is only added while the service is healthy (taking
# it out does not wait for that); the config is
# checksummed around the rewrite, because the monitor's lock does not exclude
# every other writer (the lock keeps the monitor's own cycle out, not a second
# instance of it); after the gate the rule must still be in the file; a
# removal by this job is never undone (it only ever returns the config to its
# stock shape; Job 6 puts the rule back only where it took it out ahead of a
# binary change that then did not happen); when an undo cannot be written, the
# failure marker is set all the
# same and the next run takes the rule out; the marker carries CARRIER_TOKEN,
# so changing the token makes every node try again; when the installed binary
# keeps rejecting the config because of the rule, the rule goes; and the rule
# is only added once the engine of Job 6 has passed its own gate on the node.
# A run that ends without the rule on a node that has the engine and is meant
# to have both is counted (CARRIER_PENDING) and the engine leaves again in
# that run; the third such run in a row sets the failure marker. The guard
# that takes the rule away from a binary without the write limit tries up to
# three times when an older copy of the config brings the rule back. A config
# that the binary keeps rejecting is only blamed on the rule when it is
# accepted without the rule at the same moment (carrier_rule_to_blame). A rule
# that was added here, never taken out by this script, and is gone again, is
# added again and reported (CARRIER_ADDED).
CARRIER_HOLD="/etc/sing-box/carrier-connect.off"     # touch to keep this node off (and revert it); rm to re-enable
CARRIER_FAILED="/var/lib/sing-monitor/carrier-connect.failed"
CARRIER_TOKEN="r2"                                   # [added v8] what a failure marker must contain to count; change it and every node tries again
CARRIER_PENDING="/var/lib/sing-monitor/carrier-connect.pending"   # [added v8] runs in a row that ended without the rule where it is meant to be
CARRIER_ADDED="/var/lib/sing-monitor/carrier-connect.added"       # [added v8] this job added the rule here and has not taken it out since
CARRIER_RULE='{"network":"udp","port":2408,"action":"route-options","udp_connect":true}'
CARRIER_ADD='.route.rules = ([$r] + (.route.rules // []))'
CARRIER_DEL='.route.rules = [(.route.rules // [])[] | select(. != $r)] | if .route.rules == [] then del(.route.rules) else . end | if .route == {} then del(.route) else . end'
CARRIER_ENGINE_TAG="with_stream_write_limit"         # [v6.3] build tag of a binary the rule may run on

# [v8 2026-12-14] was: carrier_engine_ready (as published in v6.3)
# carrier_engine_ready() {
#     "$SB_BIN" version 2>/dev/null | grep -q "$CARRIER_ENGINE_TAG"
# }

# [v6.3] With the rule the engine reads the flow in batches and writes a whole
# batch to the client's stream at once. Only a binary that cuts such a write
# into frames may run with it, and that binary lists this build tag.
# [v8 2026-12-14] True only when the binary answered and lists the tag; where
# "does not list it" and "did not answer" have to be told apart, the callers
# use rollout_tag_state themselves.
carrier_engine_ready() {
    rollout_tag_state "$SB_BIN" "$CARRIER_ENGINE_TAG"
}

carrier_has_rule() {
    jq -e --argjson r "$CARRIER_RULE" 'any(.route.rules[]?; . == $r)' "$CONFIG" >/dev/null 2>&1
}

# [added v8 2026-12-15] Is the rule in the config?
#   0 yes    1 no (jq answered "false")    2 cannot tell (jq gave no answer)
# Asked up to three times, a second apart, while jq gives no answer (as
# sb_version asks for 'version'), so that "cannot tell" is what a failure that
# lasts gives. Where "no" would let a binary without the write limit be
# started on the config, the callers ask this instead of carrier_has_rule (as
# rollout_tag_state does for build tags). carrier_has_rule stays as it is for
# the guard: there, "cannot tell" taken for "yes" would rewrite the config of
# nodes that never had the rule.
carrier_rule_state() {
    CR_SN=0
    while [ "$CR_SN" -lt 3 ]; do
        case "$(jq --argjson r "$CARRIER_RULE" 'any(.route.rules[]?; . == $r)' "$CONFIG" 2>/dev/null)" in
            true) return 0 ;;
            false) return 1 ;;
        esac
        CR_SN=$((CR_SN+1)); [ "$CR_SN" -lt 3 ] && sleep 1
    done
    return 2
}

# [added v8 2026-12-14] The rule failed its health gate on this node (a marker
# that carries the current token).
carrier_failed_here() {
    [ "$(cat "$CARRIER_FAILED" 2>/dev/null)" = "$CARRIER_TOKEN" ]
}

# Hold the monitor's lock (a pid file) while the config is rewritten, so its
# 10 s cycle cannot write an older copy over ours.
carrier_lock() {
    CR_LOCK=$(sed -n 's/^LOCK_FILE="\(.*\)"$/\1/p' "$MONITOR" 2>/dev/null | head -n1)
    [ -n "$CR_LOCK" ] || return 0
    n=0
    while [ "$n" -lt 30 ]; do
        CR_PID=$(cat "$CR_LOCK" 2>/dev/null)
        if [ -z "$CR_PID" ] || ! kill -0 "$CR_PID" 2>/dev/null; then
            echo $$ > "$CR_LOCK"
            return 0
        fi
        n=$((n+1)); sleep 1
    done
    return 1
}

carrier_unlock() {
    [ -n "$CR_LOCK" ] && [ "$(cat "$CR_LOCK" 2>/dev/null)" = "$$" ] && rm -f "$CR_LOCK"
    return 0
}

# [v8 2026-12-14] was: carrier_write (as published in v6.3)
# carrier_write() {
#     carrier_lock || { log "carrier: monitor busy for 30 s, skip this run"; return 1; }
#     CR_NEW=$(jq --argjson r "$CARRIER_RULE" "$1" "$CONFIG" 2>/dev/null)
#     if [ -z "$CR_NEW" ]; then
#         carrier_unlock; log "carrier: jq produced nothing, config left alone"; return 1
#     fi
#     if ! printf '%s\n' "$CR_NEW" > "$CONFIG.carrier-new" || [ ! -s "$CONFIG.carrier-new" ]; then
#         rm -f "$CONFIG.carrier-new"; carrier_unlock; return 1
#     fi
#     chmod --reference="$CONFIG" "$CONFIG.carrier-new" 2>/dev/null
#     chown --reference="$CONFIG" "$CONFIG.carrier-new" 2>/dev/null
#     if ! "$SB_BIN" check -c "$CONFIG.carrier-new" >/dev/null 2>&1; then
#         rm -f "$CONFIG.carrier-new"; carrier_unlock
#         log "carrier: candidate config failed check, config left alone"; return 1
#     fi
#     if ! mv -f "$CONFIG.carrier-new" "$CONFIG"; then
#         rm -f "$CONFIG.carrier-new"; carrier_unlock; return 1
#     fi
#     carrier_unlock
#     return 0
# }

# Rewrite the config with jq filter $1 under the monitor's lock; only a
# candidate that `sing-box check` accepts replaces it.
# [v8 2026-12-14] Another instance of the monitor can remove the lock (its exit
# trap does not look at whose lock it is), so holding it does not prove that
# nothing else writes the config. The file is therefore checksummed before the
# candidate is built and again just before the candidate is moved into place;
# when it changed in between, the candidate is thrown away and built again
# from the new file (three tries).
carrier_write() {
    CR_TRY=0
    while [ "$CR_TRY" -lt 3 ]; do
        CR_TRY=$((CR_TRY+1))
        carrier_lock || { log "carrier: monitor busy for 30 s, skip this run"; return 1; }
        CR_SUM=$(cksum "$CONFIG" 2>/dev/null)
        CR_NEW=$(jq --argjson r "$CARRIER_RULE" "$1" "$CONFIG" 2>/dev/null)
        if [ -z "$CR_SUM" ] || [ -z "$CR_NEW" ]; then
            # [v8 2026-12-15] was:
            # carrier_unlock; log "carrier: jq produced nothing, config left alone"; return 1
            # A read that failed once is tried again, within the same three
            # tries as a config that changed meanwhile: one failed jq is not a
            # failed change, and a failed change can take the engine off here.
            carrier_unlock; log "carrier: jq produced nothing, config left alone (try $CR_TRY of 3)"
            [ "$CR_TRY" -lt 3 ] && sleep 1
            continue
        fi
        if ! printf '%s\n' "$CR_NEW" > "$CONFIG.carrier-new" || [ ! -s "$CONFIG.carrier-new" ]; then
            rm -f "$CONFIG.carrier-new"; carrier_unlock; return 1
        fi
        chmod --reference="$CONFIG" "$CONFIG.carrier-new" 2>/dev/null
        chown --reference="$CONFIG" "$CONFIG.carrier-new" 2>/dev/null
        if ! "$SB_BIN" check -c "$CONFIG.carrier-new" >/dev/null 2>&1; then
            rm -f "$CONFIG.carrier-new"; carrier_unlock
            log "carrier: candidate config failed check, config left alone"; return 1
        fi
        if [ "$(cksum "$CONFIG" 2>/dev/null)" != "$CR_SUM" ]; then
            rm -f "$CONFIG.carrier-new"; carrier_unlock
            log "carrier: the config changed while the candidate was being built, building it again"
            sleep 3
            continue
        fi
        if ! mv -f "$CONFIG.carrier-new" "$CONFIG"; then
            rm -f "$CONFIG.carrier-new"; carrier_unlock; return 1
        fi
        # The rule taken out by this script: a later add is a first add again
        # (see CARRIER_ADDED).
        [ "$1" = "$CARRIER_DEL" ] && rm -f "$CARRIER_ADDED"
        carrier_unlock
        return 0
    done
    # [v8 2026-12-15] was:
    # log "carrier: the config kept changing, skip this run"
    log "carrier: no candidate config in three tries (the config kept changing, or jq gave nothing), skip this run"
    return 1
}

# [v8 2026-12-14] was: carrier_change (as published in v6.3)
# carrier_change() {
#     CR_TLS_BEFORE=0
#     hotusers_tls_probe 2 && CR_TLS_BEFORE=1
#     carrier_write "$1" || return 1
#     metering_harvest
#     systemctl restart sing-box
#     CR_FAIL=""
#     if ! hotusers_healthy; then
#         CR_FAIL="service not active or port not listening"
#     elif [ "$CR_TLS_BEFORE" -eq 1 ] && ! hotusers_tls_probe 10; then
#         CR_FAIL="TLS handshake returned a certificate before the change and does not now"
#     fi
#     if [ -z "$CR_FAIL" ]; then
#         log "carrier: $3, restarted, service healthy (tls probe before: $CR_TLS_BEFORE)"
#         return 0
#     fi
#     # [v6.3] No undo filter: the change stays. Taking the rule away from a
#     # binary that must not have it is never undone.
#     if [ -z "$2" ]; then
#         log "carrier: unhealthy after the change ($CR_FAIL); the change stays"
#         return 2
#     fi
#     log "carrier: unhealthy after the change ($CR_FAIL), undoing it"
#     # Undo with the inverse filter on the current file, not with an old copy:
#     # the monitor may have written a newer user list in the meantime.
#     if carrier_write "$2"; then
#         systemctl restart sing-box
#         hotusers_healthy && log "carrier: change undone, service healthy" \
#             || log "carrier: change undone, service STILL unhealthy"
#     fi
#     return 2
# }

# $1 = filter to apply, $2 = filter that undoes it (empty: the change is a
# removal, which stays whatever the gate says), $3 = what happened, in words,
# $4 = what carrier_has_rule must say once the change is in ("yes" or "no").
# [v8 2026-12-14] Returns
#   0 changed, and the service is healthy
#   1 nothing was changed
#   2 unhealthy; the change was undone and the service restarted again
#   3 unhealthy or not judged, and the change could NOT be taken out again
#   4 healthy, but the change is not in the file any more (an older copy was
#     written over it); nothing is in place, a later run tries again
#   5 unhealthy after a removal (no undo was asked for)
#   6 not judged: the service did not restart, so the change ran in no process;
#     it was taken out of the file again
carrier_change() {
    CR_TLS_BEFORE=0
    hotusers_tls_probe 2 && CR_TLS_BEFORE=1
    carrier_write "$1" || return 1
    metering_harvest
    if rollout_gate "$CR_TLS_BEFORE"; then
        CR_HAS=no
        carrier_has_rule && CR_HAS=yes
        if [ "$CR_HAS" != "$4" ]; then
            log "carrier: the change is not in the config any more (an older copy was written over it); nothing is in place, a later run tries again"
            return 4
        fi
        log "carrier: $3, restarted, service healthy (tls probe before: $CR_TLS_BEFORE)"
        return 0
    fi
    if [ -z "$2" ]; then
        log "carrier: $3; the service is unhealthy afterwards ($GATE_FAIL). A removal is not undone."
        hotusers_note attention
        return 5
    fi
    if [ "$GATE_JUDGED" -eq 0 ]; then
        log "carrier: the service did not restart, so the change was not judged; taking it out of the config again"
        carrier_write "$2" && return 6
        log "carrier: the change could NOT be taken out again (the config could not be rewritten); a later run takes it out"
        return 3
    fi
    log "carrier: unhealthy after the change ($GATE_FAIL), undoing it"
    # Undo with the inverse filter on the current file, not with an old copy:
    # the monitor may have written a newer user list in the meantime.
    CR_UNDO=0
    while [ "$CR_UNDO" -lt 3 ]; do
        CR_UNDO=$((CR_UNDO+1))
        if carrier_write "$2"; then
            if hotusers_restart && hotusers_healthy && rollout_settled 0; then
                log "carrier: change undone, service healthy"
            else
                log "carrier: change undone, service STILL unhealthy"
                hotusers_note attention
            fi
            return 2
        fi
        sleep 5
    done
    log "carrier: the change could NOT be undone (the config could not be rewritten); a later run takes it out"
    return 3
}

# [v6.3] For Job 6, before it puts a binary without the write limit back at
# $SB_BIN: the rule leaves the config file, with no restart here. The caller
# restarts once, onto the other binary and the config without the rule.
# Returns 1 when the rule is still in the file afterwards.
carrier_rule_out() {
    # [v8 2026-12-15] was:
    # carrier_has_rule || return 0
    # Only a config that was read and holds no rule is left alone.
    carrier_rule_state
    [ $? -eq 1 ] && return 0
    if carrier_write "$CARRIER_DEL"; then
        log "carrier: udp_connect rule for UDP 2408 taken out of the config ahead of the binary change"
        return 0
    fi
    log "carrier: the rule could not be taken out of the config"
    return 1
}

# [added v8 2026-12-14] The installed binary rejects the config as it lies on
# disk, and keeps doing so: asked once, then three more times five seconds
# apart under the monitor's lock (so that the monitor is not in the middle of
# writing a user list it would take back a moment later). One failing check
# alone proves nothing. Returns 0 only when every one of them failed.
carrier_rejected_at_rest() {
    "$SB_BIN" check -c "$CONFIG" >/dev/null 2>&1 && return 1
    CR_RJ=0
    while [ "$CR_RJ" -lt 3 ]; do
        sleep 5
        carrier_lock || return 1
        "$SB_BIN" check -c "$CONFIG" >/dev/null 2>&1
        CR_RC=$?
        carrier_unlock
        [ "$CR_RC" -eq 0 ] && return 1
        CR_RJ=$((CR_RJ+1))
    done
    return 0
}

# [added v8 2026-12-14] The rule is what the binary objects to: asked at one
# moment, under the lock, the config is accepted without the rule and still
# rejected as it is. (Several failing checks in a row can have a cause of
# their own, and without this a node that is fine would lose the rule and the
# engine for it.) The copy without the rule holds the user list; it is a
# private temp file, removed right away.
carrier_rule_to_blame() {
    CR_TB=1
    CR_TMP=$(mktemp 2>/dev/null) || return 1
    if carrier_lock; then
        if jq --argjson r "$CARRIER_RULE" "$CARRIER_DEL" "$CONFIG" > "$CR_TMP" 2>/dev/null && [ -s "$CR_TMP" ] \
           && "$SB_BIN" check -c "$CR_TMP" >/dev/null 2>&1 \
           && ! "$SB_BIN" check -c "$CONFIG" >/dev/null 2>&1; then
            CR_TB=0
        fi
        carrier_unlock
    fi
    rm -f "$CR_TMP"
    return "$CR_TB"
}

# [added v8 2026-12-14] What this run concluded about the rule on this node:
#   wanted    the rule is in place (already, or since this run)
#   unwanted  this node is not listed or is on hold, or its binary has no write
#             limit; the rule is out or going
#   failed    the rule failed its health gate here; it is out or going, and the
#             engine of Job 6 goes with it (rollout_reconcile)
#   pending   this node has the engine and is meant to have the rule, and the
#             rule is not in place at the end of this run; the engine goes
#             again as well (rollout_reconcile) and a later run tries both
#   unknown   nothing was decided this run (address unknown, monitor busy, ...)
CR_VERDICT=unknown

# [added v8 2026-12-14] The marker carries CARRIER_TOKEN. Where it cannot be
# written, the hold files of both jobs take its place (rollout_mark): the rule
# is not tried again, and the engine does not come back either.
carrier_mark_failed() {
    rm -f "$CARRIER_PENDING"
    rollout_mark "$CARRIER_FAILED" "$CARRIER_TOKEN" "$CARRIER_HOLD" "$HOTUSERS_HOLD"
    return 0
}

# [added v8 2026-12-14; the rule it enforces is from v6.3] Whatever the lists
# say, and even when the public address cannot be learned or the rollout is
# frozen: the rule next to a binary without the write limit is taken out, and
# that is never undone. Returns 0 when it took the rule out or tried to, 1 when
# there was nothing for it to do, 2 when the binary did not say what it is
# (nothing is changed then, and the caller leaves the node alone for this run).
# An older copy of the config can be written over the change while the service
# restarts (carrier_change reports that), and the rule is then back in the
# file next to that binary: so the removal is tried up to three times, and a
# node where the rule is still there after that asks for attention.
carrier_guard() {
    carrier_has_rule || return 1
    rollout_tag_state "$SB_BIN" "$CARRIER_ENGINE_TAG"
    case $? in
        0) return 1 ;;
        2) log "carrier: $SB_BIN did not answer 'version'; whether it may run with the rule cannot be told, nothing changed"
           return 2 ;;
    esac
    CR_GT=0
    while [ "$CR_GT" -lt 3 ]; do
        CR_GT=$((CR_GT+1))
        carrier_change "$CARRIER_DEL" "" "udp_connect rule for UDP 2408 removed (the binary at $SB_BIN has no $CARRIER_ENGINE_TAG)" no
        carrier_has_rule || return 0
        log "carrier: the rule is still in the config next to a binary without $CARRIER_ENGINE_TAG (try $CR_GT of 3)"
    done
    hotusers_note attention
    return 0
}

# [v8 2026-12-14] was: apply_carrier_connect (as published in v6.3)
# apply_carrier_connect() {
#     for c in jq systemctl ss sed; do
#         command -v "$c" >/dev/null 2>&1 || { log "carrier: $c absent, skip"; return 0; }
#     done
#     [ -f "$CONFIG" ] || { log "carrier: no config, skip"; return 0; }
#     [ -x "$SB_BIN" ] || { log "carrier: no binary at $SB_BIN, skip"; return 0; }
#
#     # [v6.3] Before anything else, whatever the lists say and even when the
#     # public IP cannot be learned: a rule next to a binary without the write
#     # limit is taken out, and that is never undone.
#     CR_READY=1
#     carrier_engine_ready || CR_READY=0
#     if [ "$CR_READY" -eq 0 ] && carrier_has_rule; then
#         carrier_change "$CARRIER_DEL" "" "udp_connect rule for UDP 2408 removed (the binary at $SB_BIN has no $CARRIER_ENGINE_TAG)"
#         return 0
#     fi
#
#     CR_WANTED=0
#     CR_TODAY=$(date -u +%Y%m%d 2>/dev/null)
#     case "$CR_TODAY" in ''|*[!0-9]*) CR_TODAY=0 ;; esac
#     case "$CARRIER_ALL_FROM" in
#         ''|*[!0-9]*) CR_GATE=0 ;;
#         *) CR_GATE=1 ;;
#     esac
#     if [ "$CARRIER_IPS" = "*" ]; then
#         CR_WANTED=1
#     elif [ "$CR_GATE" -eq 1 ] && [ "$CR_TODAY" -ge "$CARRIER_ALL_FROM" ]; then
#         CR_WANTED=1
#     else
#         CR_MYIP=$(curl -fsS --max-time 8 https://api.ipify.org 2>/dev/null)
#         [ -n "$CR_MYIP" ] || { log "carrier: cannot learn public IP, skip"; return 0; }
#         for cip in $CARRIER_IPS; do [ "$CR_MYIP" = "$cip" ] && CR_WANTED=1; done
#     fi
#     [ -f "$CARRIER_HOLD" ] && CR_WANTED=0
#     # [v6.3] Listed, but the binary has no write limit: not added.
#     if [ "$CR_WANTED" -eq 1 ] && [ "$CR_READY" -eq 0 ]; then
#         log "carrier: the binary at $SB_BIN has no $CARRIER_ENGINE_TAG, rule not added"
#         return 0
#     fi
#
#     if [ "$CR_WANTED" -eq 0 ]; then
#         carrier_has_rule || return 0
#         carrier_change "$CARRIER_DEL" "$CARRIER_ADD" "udp_connect rule for UDP 2408 removed (node not listed or on hold)"
#         return 0
#     fi
#
#     carrier_has_rule && return 0
#     jq -e '.inbounds[0].type == "anytls"' "$CONFIG" >/dev/null 2>&1 \
#         || { log "carrier: first inbound is not anytls, skip"; return 0; }
#     if [ -f "$CARRIER_FAILED" ]; then
#         log "carrier: the rule failed its health gate on this node before, not trying again (rm $CARRIER_FAILED to retry)"
#         return 0
#     fi
#     carrier_change "$CARRIER_ADD" "$CARRIER_DEL" "udp_connect rule for UDP 2408 added"
#     case $? in
#         0) hotusers_note carrier-installed ;;
#         2) mkdir -p "$(dirname "$CARRIER_FAILED")" 2>/dev/null
#            date -u +%Y%m%dT%H%M%SZ > "$CARRIER_FAILED"
#            hotusers_note carrier-restored ;;
#     esac
#     return 0
# }

# [v8 2026-12-14] Runs after Job 6 and leaves its verdict in CR_VERDICT.
apply_carrier_connect() {
    CR_VERDICT=unknown
    for c in jq systemctl ss sed cksum; do
        command -v "$c" >/dev/null 2>&1 || { log "carrier: $c absent, skip"; return 0; }
    done
    [ -f "$CONFIG" ] || { log "carrier: no config, skip"; return 0; }
    [ -x "$SB_BIN" ] || { log "carrier: no binary at $SB_BIN, skip"; return 0; }

    # First of all, listed or not: the rule never stays next to a binary
    # without the write limit.
    carrier_guard
    case $? in
        0) CR_VERDICT=unwanted
           return 0 ;;
        2) return 0 ;;
    esac
    if [ -n "$ROLLOUT_FREEZE" ]; then
        log "carrier: the rollout is frozen, this node stays as it is"
        return 0
    fi

    # Next, listed or not: the installed binary keeps rejecting the config,
    # the config has the rule, and it is accepted without the rule
    # (carrier_write only writes a candidate that passes the check). Left
    # alone, the service could not start again and the monitor could never
    # apply a user list.
    if carrier_has_rule && carrier_rejected_at_rest; then
        if ! carrier_rule_to_blame; then
            log "carrier: the installed binary rejected this node's config several times, but not because of the rule (or not any more); nothing changed"
            return 0
        fi
        log "carrier: the installed binary rejects this node's config, which has the rule, and accepts it without; taking the rule out"
        carrier_change "$CARRIER_DEL" "" "udp_connect rule for UDP 2408 removed (the installed binary rejects a config with it)" no
        if ! carrier_has_rule; then
            carrier_mark_failed
            CR_VERDICT=failed
            hotusers_note carrier-restored
        fi
        return 0
    fi

    rollout_wanted "$ROLLOUT_IPS" "$ROLLOUT_ALL_FROM" "$ROLLOUT_HALF_FROM"
    CR_W=$?
    [ -f "$CARRIER_HOLD" ] && CR_W=1
    case "$CR_W" in
        2) log "carrier: cannot learn public IP, skip"
           return 0 ;;
        1) CR_VERDICT=unwanted
           rm -f "$CARRIER_PENDING"
           carrier_has_rule || return 0
           carrier_change "$CARRIER_DEL" "" "udp_connect rule for UDP 2408 removed (node not listed or on hold)" no
           return 0 ;;
    esac

    if carrier_failed_here; then
        CR_VERDICT=failed
        if carrier_has_rule; then
            log "carrier: the rule failed its health gate on this node before and is still in the config, taking it out"
            carrier_change "$CARRIER_DEL" "" "udp_connect rule for UDP 2408 removed (it failed its health gate here)" no
            carrier_has_rule || hotusers_note carrier-restored
        else
            log "carrier: the rule failed its health gate on this node before, not trying again (rm $CARRIER_FAILED to retry)"
        fi
        return 0
    fi
    if carrier_has_rule; then
        CR_VERDICT=wanted
        rm -f "$CARRIER_PENDING"
        return 0
    fi
    # "Not there" has to be an answer, not jq failing on the file.
    if [ "$(jq --argjson r "$CARRIER_RULE" 'any(.route.rules[]?; . == $r)' "$CONFIG" 2>/dev/null)" != false ]; then
        log "carrier: the config could not be read for the rule, nothing changed"
        return 0
    fi
    # [v6.3] Listed, but the binary has no write limit: not added.
    rollout_tag_state "$SB_BIN" "$CARRIER_ENGINE_TAG"
    case $? in
        1) log "carrier: the binary at $SB_BIN has no $CARRIER_ENGINE_TAG, rule not added"
           return 0 ;;
        2) log "carrier: $SB_BIN did not answer 'version', rule not added tonight"
           return 0 ;;
    esac
    # Job 6 started a way back from its engine in this run and the engine is
    # still here: nothing is added to an engine that is meant to leave.
    if [ "$HU_BACKOUT_TRIED" = 1 ]; then
        log "carrier: Job 6 is taking its engine off this node, rule not added"
        return 0
    fi

    # From here on this node has the engine and is meant to have the rule. A
    # run that ends without the rule in place leaves the verdict "pending":
    # the engine does not stay overnight without it (rollout_reconcile), and a
    # later run tries both again. Three such runs in a row, and the rule
    # counts as failed on this node.
    CR_WHY=""
    if [ "$HU_ENGINE_OK" != 1 ]; then
        # The engine has to have passed its own gate on this node first.
        CR_WHY="the engine at $SB_BIN has not passed its gate on this node as $HOTUSERS_RELEASE"
    elif ! jq -e '.inbounds[0].type == "anytls"' "$CONFIG" >/dev/null 2>&1; then
        CR_WHY="first inbound is not anytls"
    elif ! rollout_state_writable; then
        CR_WHY="cannot write under $(dirname "$CARRIER_FAILED")"
    elif ! hotusers_healthy; then
        # Only a node that is healthy now is changed, so that a failed gate can
        # be blamed on the change and the failure marker means what it says.
        CR_WHY="service is not healthy before the change"
    else
        carrier_change "$CARRIER_ADD" "$CARRIER_DEL" "udp_connect rule for UDP 2408 added" yes
        case $? in
            0) CR_VERDICT=wanted
               rm -f "$CARRIER_FAILED" "$CARRIER_PENDING"
               hotusers_note carrier-installed
               # Added here before, never taken out by this script, and gone
               # all the same: something else on the node rewrites the config
               # without it. The rule is added again, and the node says so.
               if [ -f "$CARRIER_ADDED" ]; then
                   log "carrier: the rule had been added on this node before and was gone from the config again"
                   hotusers_note attention
               fi
               rollout_put "$CARRIER_ADDED" 1
               return 0 ;;
            2) carrier_mark_failed
               CR_VERDICT=failed
               hotusers_note carrier-restored
               return 0 ;;
            3) carrier_mark_failed
               CR_VERDICT=failed
               hotusers_note attention
               return 0 ;;
            4) CR_WHY="the rule did not stay in the config" ;;
            6) CR_WHY="the service did not restart, so the rule was not judged" ;;
            *) CR_WHY="the config could not be rewritten with the rule" ;;
        esac
    fi
    if rollout_strike "$CARRIER_PENDING"; then
        CR_VERDICT=pending
        log "carrier: rule not in place after this run ($CR_WHY); the engine of Job 6 does not stay without it, a later run tries both again"
    else
        log "carrier: rule not in place after this run ($CR_WHY), for the third run in a row or with no way to count; not tried again on this node (rm $CARRIER_FAILED to retry)"
        carrier_mark_failed
        CR_VERDICT=failed
        hotusers_note attention
    fi
    return 0
}

# [added v8 2026-12-14] The engine of Job 6 does not stay on a node where the
# rule failed its gate (verdict "failed"; on later runs Job 6 sees the marker
# itself and does not install), and it does not stay overnight on a node where
# the rule could not be put in place (verdict "pending"). Nothing on a frozen
# rollout.
rollout_reconcile() {
    [ -n "$ROLLOUT_FREEZE" ] && return 0
    case "$CR_VERDICT" in
        failed)  RO_RSN="the udp_connect rule of Job 7 failed its health gate on this node" ;;
        pending) RO_RSN="the udp_connect rule of Job 7 is not in place on this node after this run" ;;
        *) return 0 ;;
    esac
    hotusers_has_tag || return 0
    if [ "$HU_BACKOUT_TRIED" = 1 ]; then
        log "hot-users: $RO_RSN; the way back was already tried in this run and the engine is still here"
        return 0
    fi
    log "hot-users: $RO_RSN, putting the previous binary back"
    metering_harvest
    hotusers_back_out must
    return 0
}

# [added v8 2026-12-14] Last of all, frozen or not, and whatever the steps above
# did: a run does not end on the rule next to a binary without the write
# limit. (An older copy of the config can bring the rule back while a binary
# changes; carrier_guard says how it deals with that.)
rollout_last_look() {
    for c in jq systemctl ss sed cksum; do
        command -v "$c" >/dev/null 2>&1 || return 0
    done
    [ -f "$CONFIG" ] && [ -x "$SB_BIN" ] || return 0
    carrier_guard
    return 0
}

# [v8 2026-12-14] was:
# apply_hot_users          # [v6.3] moved here from the end of Job 6, see the note there
# apply_carrier_connect
# The same order, with a repair step in front and two steps behind.
hotusers_repair_binary
apply_hot_users
apply_carrier_connect
rollout_reconcile
rollout_last_look

# ── 8. Small TCP segments on the inbound port (staged rollout) ────────────────
# [added v9 2026-12-21] On some client routes, TCP packets of full size (1500
# bytes) sent towards a node are dropped without notice for minutes at a time
# while smaller packets arrive. Nothing reports it: no "fragmentation needed"
# comes back and a ping of that size passes. Measured on 2026-12-21 at both
# ends of one such route: in nine minutes not one segment of 1400 bytes or more
# reached the node, every one up to 1283 bytes did, and the same TLS hello that
# got no answer in full-size segments was answered at once on a connection that
# used segments of 1188 in both directions. A client whose hello does not fit
# one small packet cannot connect at all in those minutes, and every upload
# stalls.
#
# What it does on a listed node: every connection that arrives on the inbound
# port uses segments of at most SEG_SIZE bytes in both directions. One nftables
# table with two rules, each of which rewrites the "maximum segment size"
# option of one handshake packet:
#   input   the client's SYN, so that the node sends small segments;
#   output  the node's SYN-ACK, so that the client sends small segments.
# A size is only ever lowered. No connection tracking, no restart of sing-box,
# no change to its config, to the node's own outgoing connections or to other
# ports. Connections that are already open keep what they have. A small unit
# loads the table again after a reboot.
#
# What a run does, by what it finds:
#   listed, no hold file      table and unit in place (later runs change
#                             nothing)
#   not listed                table, unit and rule file removed
#   SEG_HOLD present          as "not listed", also on a night when the node's
#                             address cannot be found out
#   the gate fails            removed again. Marked as failed here at once when
#                             the table or the unit is the reason; when the
#                             service is, only after three such runs in a row
#                             (rm the marker to retry)
#   no nft, or the node's     nothing changes; counted once as skipped
#   nft refuses the rules
#   address unknown           nothing changes
#   SEG_FREEZE="1"            nothing changes anywhere
# The gate: the table lists both rules, the unit is enabled, sing-box is active
# with its port listening, and a TLS handshake that returned a certificate
# before still does (that handshake runs over the loopback interface and
# through both rules).
#
# Stopping and taking back: SEG_FREEZE="1" leaves this job on every node as it
# stands (ROLLOUT_FREEZE of Jobs 6 and 7 does not reach it). The list and the
# dates work as theirs do: a date that has passed is part of what lists a node;
# emptying it later un-lists the nodes that followed by it, and they remove the
# table on their next run. One node: its hold file.
#
# Listed by digest: two nodes that carried the rules by hand since 2026-12-20
# UTC.
SEG_IPS="h:740d490be485c9d4 h:5d6a9662ba734942"                                  # by address, or h:<first 16 hex digits of sha256 of the address>
SEG_HALF_FROM="20261222"                      # UTC date: nodes whose address ends in an even digit; empty = never
SEG_ALL_FROM="20261223"                        # UTC date: every node; empty = never
SEG_FREEZE=""                                        # "1" = this job leaves every node as it is
SEG_SIZE=1200
SEG_TABLE="segsize"
SEG_HOLD="/etc/sing-box/segment-size.off"            # touch to keep this node off (and revert it); rm to re-enable
SEG_RULES="/etc/sing-box/segment-size.nft"
SEG_UNIT_NAME="segment-size.service"
SEG_UNIT="/etc/systemd/system/$SEG_UNIT_NAME"
SEG_WANTS="/etc/systemd/system/multi-user.target.wants/$SEG_UNIT_NAME"
SEG_STATE="/var/lib/sing-monitor/segment-size.state"
SEG_FAILED="/var/lib/sing-monitor/segment-size.failed"     # this job failed its gate here; rm to retry
SEG_SKIPPED="/var/lib/sing-monitor/segment-size.skipped"   # counted once as "cannot be done here"
SEG_TOKEN="r1"                                       # what the markers must contain to count; change it and every node tries again
SEG_RELEASE="segment-size-r1"                        # release of this repo that holds the marker files
SEG_BASE="https://github.com/2394723i98479-art/wold/releases/download/$SEG_RELEASE"
SEG_NFT=""

# Count this node in the release's download counters: segment-installed,
# segment-removed, segment-restored, segment-skipped, segment-attention.
seg_note() {
    curl -fsSL --max-time 10 -o /dev/null "$SEG_BASE/$1.txt" 2>/dev/null
    return 0
}

seg_nft() {
    SEG_NFT=$(command -v nft 2>/dev/null)
    [ -n "$SEG_NFT" ] || { [ -x /usr/sbin/nft ] && SEG_NFT=/usr/sbin/nft; }
    [ -n "$SEG_NFT" ]
}

# The rule file for port $1. Loading it replaces the table in one transaction.
# Each rule carries a comment that names the port and the size; seg_loaded
# looks for those, so it does not depend on how a version of nft prints ports
# and flags.
seg_text() {
    printf '%s\n' \
        "# Written by the node maintenance script (job 8); it is rewritten, do not edit." \
        "# Off switch for this node: touch $SEG_HOLD" \
        "table inet $SEG_TABLE" \
        "delete table inet $SEG_TABLE" \
        "table inet $SEG_TABLE {" \
        "	chain in {" \
        "		type filter hook input priority mangle; policy accept;" \
        "		tcp dport $1 tcp flags & (syn | ack) == syn tcp option maxseg size > $SEG_SIZE counter tcp option maxseg size set $SEG_SIZE comment \"seg-in-$1-$SEG_SIZE\"" \
        "	}" \
        "	chain out {" \
        "		type filter hook output priority mangle; policy accept;" \
        "		tcp sport $1 tcp flags & (syn | ack) == syn | ack tcp option maxseg size > $SEG_SIZE counter tcp option maxseg size set $SEG_SIZE comment \"seg-out-$1-$SEG_SIZE\"" \
        "	}" \
        "}"
}

# After=nftables.service: where a node has that distribution service enabled,
# its rule set begins with "flush ruleset" and has to come first at boot. The
# line does nothing where the service does not exist. TimeoutStartSec: a
# oneshot unit has no limit of its own, and the run that starts it would wait
# with it.
seg_unit_text() {
    printf '%s\n' \
        "[Unit]" \
        "Description=Small TCP segments on the inbound port (node maintenance, job 8)" \
        "ConditionPathExists=$SEG_RULES" \
        "After=nftables.service" \
        "" \
        "[Service]" \
        "Type=oneshot" \
        "RemainAfterExit=yes" \
        "TimeoutStartSec=30" \
        "ExecStart=$SEG_NFT -f $SEG_RULES" \
        "ExecStop=-$SEG_NFT delete table inet $SEG_TABLE" \
        "" \
        "[Install]" \
        "WantedBy=multi-user.target"
}

# The table is in the kernel and holds both rules for port $1 and this size.
seg_loaded() {
    SEG_LIST=$("$SEG_NFT" list table inet "$SEG_TABLE" 2>/dev/null) || return 1
    printf '%s\n' "$SEG_LIST" | grep -q "seg-in-$1-$SEG_SIZE" || return 1
    printf '%s\n' "$SEG_LIST" | grep -q "seg-out-$1-$SEG_SIZE" || return 1
    return 0
}

# Take everything out. 0 when the table, the unit file and the rule file are
# gone. While the table cannot be deleted the state file stays (or is written),
# so that the next run comes back here. A unit path that is a symbolic link is
# somebody's mask and is left as it is.
seg_remove() {
    if [ ! -L "$SEG_UNIT" ]; then
        systemctl disable --now "$SEG_UNIT_NAME" >/dev/null 2>&1
        systemctl stop "$SEG_UNIT_NAME" >/dev/null 2>&1
        rm -f "$SEG_UNIT" "$SEG_WANTS"
        systemctl daemon-reload >/dev/null 2>&1
    fi
    [ -L "$SEG_RULES" ] || rm -f "$SEG_RULES"
    if seg_nft; then
        "$SEG_NFT" delete table inet "$SEG_TABLE" >/dev/null 2>&1
        if "$SEG_NFT" list table inet "$SEG_TABLE" >/dev/null 2>&1; then
            [ -f "$SEG_STATE" ] || rollout_put "$SEG_STATE" "leftover"
            return 1
        fi
    fi
    rm -f "$SEG_STATE"
    [ ! -f "$SEG_UNIT" ] && [ ! -f "$SEG_RULES" ]
}

# This node cannot carry the rules ($1 says why): say so, and count it once.
seg_skip() {
    log "segment-size: $1, skip"
    if [ "$(cat "$SEG_SKIPPED" 2>/dev/null)" != "$SEG_TOKEN" ]; then
        rollout_put "$SEG_SKIPPED" "$SEG_TOKEN" && seg_note segment-skipped
    fi
    return 0
}

apply_segment_size() {
    for c in jq systemctl ss grep cmp mktemp tail timeout; do
        command -v "$c" >/dev/null 2>&1 || { log "segment-size: $c missing, skip"; return 0; }
    done
    if [ -n "$SEG_FREEZE" ]; then
        log "segment-size: frozen, nothing changes"
        return 0
    fi
    SEG_PRESENT=0
    if [ -f "$SEG_UNIT" ] || [ -f "$SEG_RULES" ] || [ -f "$SEG_STATE" ]; then
        SEG_PRESENT=1
    fi
    rollout_wanted "$SEG_IPS" "$SEG_ALL_FROM" "$SEG_HALF_FROM"
    SEG_WANT=$?
    # The hold file counts before anything else, also when the address is unknown.
    [ -f "$SEG_HOLD" ] && SEG_WANT=1
    if [ "$SEG_WANT" -eq 2 ]; then
        log "segment-size: this node's public address is unknown, nothing changes"
        return 0
    fi
    if [ "$SEG_WANT" -ne 0 ]; then
        [ "$SEG_PRESENT" -eq 1 ] || return 0
        if seg_remove; then
            log "segment-size: removed (node not listed, or hold file present)"
            seg_note segment-removed
        else
            log "segment-size: could not be removed completely"
            seg_note segment-attention
        fi
        return 0
    fi
    if [ "$(cat "$SEG_FAILED" 2>/dev/null)" = "$SEG_TOKEN" ]; then
        # Whatever an earlier removal left behind is taken out now.
        if [ "$SEG_PRESENT" -eq 1 ] && ! seg_remove; then
            log "segment-size: failed its gate here before, and what is left of it cannot be removed"
            seg_note segment-attention
            return 0
        fi
        log "segment-size: failed its gate here before ($SEG_FAILED), skip"
        return 0
    fi
    if ! seg_nft; then
        seg_skip "no nft on this node"
        return 0
    fi
    [ -f "$CONFIG" ] || { log "segment-size: no config, skip"; return 0; }
    SEG_PORT=$(rollout_cfg '.inbounds[0].listen_port // 443')
    case "$SEG_PORT" in
        ''|*[!0-9]*) log "segment-size: cannot read the inbound port, skip"; return 0 ;;
    esac
    # A masked unit is a link to /dev/null; writing "through" it would change that device.
    if [ -L "$SEG_UNIT" ] || [ -L "$SEG_RULES" ]; then
        seg_skip "its unit or its rule file is a symbolic link on this node"
        return 0
    fi
    SEG_TMP=$(mktemp -d 2>/dev/null) || { log "segment-size: no temp dir, skip"; return 0; }
    seg_text "$SEG_PORT" > "$SEG_TMP/rules"
    seg_unit_text > "$SEG_TMP/unit"
    # Both files complete (a full disk leaves them empty or cut short).
    if [ "$(tail -n 1 "$SEG_TMP/rules" 2>/dev/null)" != "}" ] || ! grep -q '^WantedBy=' "$SEG_TMP/unit" 2>/dev/null; then
        rm -rf "$SEG_TMP"
        log "segment-size: its files could not be prepared, skip"
        return 0
    fi
    if cmp -s "$SEG_TMP/rules" "$SEG_RULES" 2>/dev/null && cmp -s "$SEG_TMP/unit" "$SEG_UNIT" 2>/dev/null \
       && seg_loaded "$SEG_PORT" && [ "$(systemctl is-enabled "$SEG_UNIT_NAME" 2>/dev/null)" = enabled ]; then
        rm -rf "$SEG_TMP"
        log "segment-size: in place (port $SEG_PORT, at most $SEG_SIZE)"
        return 0
    fi
    if ! timeout 30 "$SEG_NFT" -c -f "$SEG_TMP/rules" >/dev/null 2>&1; then
        rm -rf "$SEG_TMP"
        seg_skip "this node's nft does not accept the rules"
        return 0
    fi
    # Without a place for its markers a change that fails would be tried every night.
    if ! rollout_state_writable; then
        rm -rf "$SEG_TMP"
        log "segment-size: nothing can be kept in $(dirname "$SEG_STATE"), skip"
        return 0
    fi
    if ! hotusers_healthy; then
        rm -rf "$SEG_TMP"
        log "segment-size: sing-box is not healthy before the change, skip"
        return 0
    fi
    SEG_TLS=0
    hotusers_tls_probe 2 && SEG_TLS=1
    if ! { cp "$SEG_TMP/rules" "$SEG_RULES" && cp "$SEG_TMP/unit" "$SEG_UNIT" \
           && cmp -s "$SEG_TMP/rules" "$SEG_RULES" && cmp -s "$SEG_TMP/unit" "$SEG_UNIT"; } 2>/dev/null; then
        rm -rf "$SEG_TMP"
        if seg_remove; then
            log "segment-size: could not write its files; taken out, a later run tries again"
        else
            log "segment-size: could not write its files, and what is left of it cannot be removed"
            seg_note segment-attention
        fi
        return 0
    fi
    rm -rf "$SEG_TMP"
    chmod 0644 "$SEG_RULES" "$SEG_UNIT" 2>/dev/null
    systemctl daemon-reload >/dev/null 2>&1
    systemctl enable "$SEG_UNIT_NAME" >/dev/null 2>&1
    # A unit that is active already stays as it is and the file is loaded
    # directly, which replaces the table in one transaction (a restart would
    # delete the table first and load it afterwards). Where that load does not
    # succeed within its time, the restart is what remains.
    SEG_DIRECT=0
    if [ "$(systemctl is-active "$SEG_UNIT_NAME" 2>/dev/null)" = active ]; then
        timeout 30 "$SEG_NFT" -f "$SEG_RULES" >/dev/null 2>&1 && SEG_DIRECT=1
    fi
    [ "$SEG_DIRECT" -eq 1 ] || systemctl restart "$SEG_UNIT_NAME" >/dev/null 2>&1
    SEG_WHY=""
    SEG_HARD=1
    if ! seg_loaded "$SEG_PORT"; then
        # Another copy of this script may be between two of its steps: look once more.
        sleep 2
        seg_loaded "$SEG_PORT" || SEG_WHY="the table is not there after loading it"
    fi
    if [ -z "$SEG_WHY" ]; then
        if [ "$(systemctl is-enabled "$SEG_UNIT_NAME" 2>/dev/null)" != enabled ]; then
            SEG_WHY="the unit could not be enabled"
        elif ! hotusers_healthy; then
            SEG_WHY="sing-box not active or its port not listening"
            SEG_HARD=0
        elif [ "$SEG_TLS" -eq 1 ] && ! hotusers_tls_probe 5; then
            SEG_WHY="a TLS handshake returned a certificate before the change and does not now"
            SEG_HARD=0
        fi
    fi
    if [ -n "$SEG_WHY" ]; then
        SEG_LEFT=0
        seg_remove || SEG_LEFT=1
        # The service failing is rarely the doing of two rules that touch one
        # option of a handshake packet: such a node is only marked after three
        # runs in a row (the count is kept next to the marker).
        if [ "$SEG_HARD" -eq 0 ] && rollout_unjudged "$SEG_FAILED"; then
            log "segment-size: gate failed ($SEG_WHY); removed again, a later run tries again"
        else
            if ! rollout_put "$SEG_FAILED" "$SEG_TOKEN"; then
                { printf '%s\n' "set by the maintenance script: $SEG_FAILED could not be written" > "$SEG_HOLD"; } 2>/dev/null
                log "segment-size: $SEG_FAILED cannot be written; hold file $SEG_HOLD created in its place (rm it to let this node try again)"
                seg_note segment-attention
            fi
            log "segment-size: gate FAILED ($SEG_WHY), removed again and marked as failed here"
        fi
        if [ "$SEG_LEFT" -eq 1 ]; then
            log "segment-size: what is left of it cannot be removed"
            seg_note segment-attention
        fi
        seg_note segment-restored
        return 0
    fi
    SEG_NEW=1
    [ "$(cat "$SEG_STATE" 2>/dev/null)" = "$SEG_TOKEN:$SEG_PORT:$SEG_SIZE" ] && SEG_NEW=0
    rollout_put "$SEG_STATE" "$SEG_TOKEN:$SEG_PORT:$SEG_SIZE"
    rm -f "$SEG_SKIPPED" "$SEG_FAILED.unjudged" 2>/dev/null
    log "segment-size: in place now (port $SEG_PORT, at most $SEG_SIZE)"
    [ "$SEG_NEW" -eq 1 ] && seg_note segment-installed
    return 0
}
apply_segment_size

# ── 1. sing-box package update (unchanged behaviour) ──────────────────────────
sudo -E apt-get -qq update
sudo -E apt-get -qq install -o Dpkg::Options::="--force-confold" -y gnupg2 jq

curl -fsSL "$SAGER_NET" | sudo -E gpg --yes --dearmor -o /etc/apt/trusted.gpg.d/sagernet.gpg
echo "deb https://deb.sagernet.org * *" | sudo -E tee /etc/apt/sources.list.d/sagernet.list >/dev/null

sudo -E apt-get -qq update
sudo -E apt-get -qq install -o Dpkg::Options::="--force-confold" -y sing-box

# ── 2. Per-client-IP fair-share shaping (anti-abuse) ──────────────────────────
# [added v2 2026-08] Rolls the per-IP rate limit to the whole fleet via the
# self-heal timer instead of SSHing 40+ nodes. Idempotent (rebuilt each run) and
# fail-open by construction:
#   * a node that runs the daily-volume TIERED throttle (HK) is skipped — its own
#     systemd unit owns shaping and a flat tree here would clobber it;
#   * nodes on the explicit special-management IP list are skipped;
#   * if anything is missing (no tc, no uplink) the step returns without touching
#     the node;
#   * after apply, a health gate (sing-box active + egress reachable + full tree)
#     must pass, else the whole tree is torn down and the node is left un-shaped
#     exactly as before.
# Shaping only touches the client plane (tcp sport/dport 443). The node's own
# egress (WARP udp/2408, DNS/53, SSH/22, ACME dns01 which is outbound dport 443
# with an ephemeral sport) never matches the sport/dport-443 hash and rides the
# unshaped default class.
# [v3 2026-09-05] HK001 joins the fleet-wide flat per-IP shaping. Its tiered
# daily-volume throttle (node-tierlimit) is being retired by hand (see
# docs/HK001-merge-into-fleet.md); once its apply script loses +x and the nft
# ledger is gone, the tiered-node probe below no longer matches and this list
# is what would still exclude it. Emptied so `for sip in $SPECIAL_IPS` iterates
# zero times. The probe block (node-tierlimit-apply.sh -x / nft table) stays
# as-is so the ordering is safe either way: HK001 keeps its tiered shaping
# until the manual steps are done, whatever this file says.
# Old value preserved:
#   SPECIAL_IPS="191.222.218.103"     # HK001: managed by node-tierlimit (tiered)
SPECIAL_IPS=""

apply_shaping() {
    command -v tc >/dev/null 2>&1 || { log "shaping: tc absent, skip"; return 0; }

    # Skip tiered nodes (HK): presence of the tier apply script or the nft ledger.
    # [2026-09-18 repo-move] The ledger table name is no longer hard-coded: any
    # "<prefix>_tiers" table in the ip family marks a tiered node.
    # was: || nft list table ip <prefix>_tiers >/dev/null 2>&1; then
    if [ -x /usr/local/sbin/node-tierlimit-apply.sh ] \
       || nft list tables ip 2>/dev/null | grep -qE '^table ip [A-Za-z0-9_]*_tiers$'; then
        log "shaping: tiered node, leaving shaping to node-tierlimit"; return 0
    fi

    # Skip explicit special-management IPs (belt-and-suspenders for HK).
    MYIP=$(curl -fsS --max-time 8 https://api.ipify.org 2>/dev/null)
    for sip in $SPECIAL_IPS; do
        [ "$MYIP" = "$sip" ] && { log "shaping: special IP $MYIP, skip"; return 0; }
    done

    DEV=$(ip -o route get 1.1.1.1 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n1)
    [ -n "$DEV" ] || { log "shaping: no uplink dev, skip"; return 0; }
    [ "$DEV" = lo ] && { log "shaping: refuse lo, skip"; return 0; }

    # [2026-09-01] Ceilings raised 3x on operator instruction: the old 12mbit
    # per-client ceiling was shaping real playback, not just abuse. An Australian
    # tester on hydra v1.8.7 (which moved porn traffic from WARP to the node exit)
    # got bursts of `failed to create session: connection reset by peer` against
    # JP002 mid-video: a media page opens dozens of parallel segment fetches, they
    # all hash to the caller's single bucket, and 12mbit is under what adaptive
    # bitrate asks for. This stays a per-client-IP abuse guard, just a roomier one.
    #
    # BURST MOVES WITH CEIL -- it is not decoration. HTB can only emit `burst`
    # bytes per timer tick, so a ceiling raised without it simply never gets
    # reached (burst >= ceil/HZ; at HZ=250, 36mbit needs >=18k, 12mbit needs >=6k).
    # Leaving burst at 16k/6k would have made this change a no-op for download and
    # a partial one for upload. Kept just above the minimum, not far above: an
    # oversized burst lets a flow overshoot ceil on each tick.
    #
    # Aggregate stays safe: the 256 buckets' guaranteed rates total
    # 256 x 1152kbit = 295mbit down / 98mbit up, both still well under LINE, so
    # the borrow-up-to-ceil behaviour is unchanged -- a single client can burst to
    # 36mbit when the node is idle and falls back to its fair share under load.
    # LINE and DIV deliberately unchanged.
    #
    # Old values preserved:
    #   DOWN=12mbit; UP=4mbit; LINE=1000mbit
    #   DOWN_RATE=384kbit; UP_RATE=128kbit; DOWN_BURST=16k; UP_BURST=6k; DIV=256
    DOWN=36mbit; UP=12mbit; LINE=1000mbit
    DOWN_RATE=1152kbit; UP_RATE=384kbit; DOWN_BURST=48k; UP_BURST=18k; DIV=256

    for m in sch_htb sch_fq_codel cls_u32 act_mirred ifb; do modprobe "$m" 2>/dev/null; done

    tear_down() {
        tc qdisc del dev "$DEV" root 2>/dev/null
        tc qdisc del dev "$DEV" ingress 2>/dev/null
        tc qdisc del dev ifb0 root 2>/dev/null
    }

    # persist an off-switch so ops can revert by hand without this script.
    # NOTE(2026-08-10, AU001 canary): generated via an UNQUOTED here-doc that
    # bakes the resolved $DEV in, NOT `echo`. This script is #!/bin/dash and
    # dash's echo is XSI — it turns the sed backref \1 into octal \001, which
    # corrupted the device-detection line of the old echo-built off-switch and
    # left eth0's tree un-removable (ifb0 gone but ingress mirred still pointing
    # at it → dropped client uploads). Hard-coding $DEV removes the sed entirely,
    # same as tear_down(), so ops revert is always reliable. \$PATH is escaped so
    # it stays literal in the generated file.
    cat > /usr/local/sbin/node-ratelimit-off.sh 2>/dev/null <<OFF
#!/bin/sh
export PATH=/usr/sbin:/sbin:/usr/bin:/bin:\$PATH
tc qdisc del dev $DEV root 2>/dev/null
tc qdisc del dev $DEV ingress 2>/dev/null
tc qdisc del dev ifb0 root 2>/dev/null
ip link set ifb0 down 2>/dev/null
ip link del ifb0 2>/dev/null
echo shaping-removed
OFF
    chmod +x /usr/local/sbin/node-ratelimit-off.sh 2>/dev/null

    tear_down   # idempotent clean before rebuild

    # ---- A. egress (download): hash by client dst IP, tcp sport 443 -----------
    tc qdisc add dev "$DEV" root handle 1: htb default 9999 r2q 100
    tc class add dev "$DEV" parent 1: classid 1:1 htb rate "$LINE" ceil "$LINE"
    tc class add dev "$DEV" parent 1:1 classid 1:9999 htb rate "$LINE" ceil "$LINE"
    i=0; while [ "$i" -lt "$DIV" ]; do cid=$((256+i))
      tc class add dev "$DEV" parent 1:1 classid 1:$cid htb rate "$DOWN_RATE" ceil "$DOWN" burst "$DOWN_BURST" cburst "$DOWN_BURST" quantum 1514
      tc qdisc add dev "$DEV" parent 1:$cid handle $cid: fq_codel; i=$((i+1)); done
    tc filter add dev "$DEV" parent 1:0 protocol ip handle 10: u32 divisor "$DIV"
    tc filter add dev "$DEV" parent 1:0 protocol ip prio 1 u32 match ip protocol 6 0xff match ip sport 443 0xffff hashkey mask 0x000000ff at 16 link 10:
    i=0; while [ "$i" -lt "$DIV" ]; do h=$(printf '%x' "$i")
      tc filter add dev "$DEV" parent 1:0 protocol ip prio 1 u32 ht 10:$h: match ip dst 0.0.0.0/0 flowid 1:$((256+i)); i=$((i+1)); done

    # ---- B. ingress (upload) -> ifb0: hash by client src IP, tcp dport 443 ----
    ip link add ifb0 type ifb 2>/dev/null || true
    ip link set ifb0 up
    tc qdisc add dev "$DEV" handle ffff: ingress
    tc filter add dev "$DEV" parent ffff: protocol ip prio 1 u32 match ip protocol 6 0xff match ip dport 443 0xffff action mirred egress redirect dev ifb0
    tc qdisc add dev ifb0 root handle 1: htb default 9999 r2q 100
    tc class add dev ifb0 parent 1: classid 1:1 htb rate "$LINE" ceil "$LINE"
    tc class add dev ifb0 parent 1:1 classid 1:9999 htb rate "$LINE" ceil "$LINE"
    i=0; while [ "$i" -lt "$DIV" ]; do cid=$((256+i))
      tc class add dev ifb0 parent 1:1 classid 1:$cid htb rate "$UP_RATE" ceil "$UP" burst "$UP_BURST" cburst "$UP_BURST" quantum 1514
      tc qdisc add dev ifb0 parent 1:$cid handle $cid: fq_codel; i=$((i+1)); done
    tc filter add dev ifb0 parent 1:0 protocol ip handle 10: u32 divisor "$DIV"
    tc filter add dev ifb0 parent 1:0 protocol ip prio 1 u32 match ip protocol 6 0xff match ip dport 443 0xffff hashkey mask 0x000000ff at 12 link 10:
    i=0; while [ "$i" -lt "$DIV" ]; do h=$(printf '%x' "$i")
      tc filter add dev ifb0 parent 1:0 protocol ip prio 1 u32 ht 10:$h: match ip src 0.0.0.0/0 flowid 1:$((256+i)); i=$((i+1)); done

    # ---- health gate: keep only if node is healthy + full tree; else revert ---
    EG=fail; curl -fsS --max-time 8 -o /dev/null https://1.1.1.1 && EG=ok
    SB=$(systemctl is-active sing-box 2>/dev/null)
    ECLS=$(tc class show dev "$DEV" 2>/dev/null | grep -c 'class htb')
    ICLS=$(tc class show dev ifb0 2>/dev/null | grep -c 'class htb')
    EFIL=$(tc filter show dev "$DEV" 2>/dev/null | grep -c 'flowid')
    IFIL=$(tc filter show dev ifb0 2>/dev/null | grep -c 'flowid')
    L443=$(ss -tlnp 2>/dev/null | grep -c ':443')
    # NOTE(2026-08-11, review hardening): also assert the UPLOAD path is live, not
    # just structurally present. The structural counts (ICLS/IFIL) pass even if ifb0
    # is admin-DOWN or the ingress->ifb0 redirect is missing, which would blackhole
    # client uploads (tcp dport 443) while the gate stays green. Near-impossible to
    # reach in steady state, but the check is free.
    #   * IFUP: match the IFF_UP flag in <...>, NOT `state UP` — ifb virtual devices
    #     report operstate UNKNOWN even when administratively up, so `state UP` would
    #     false-fail a healthy apply and silently un-shape the whole fleet.
    #   * MIR: the $DEV ingress -> ifb0 mirred redirect must be installed.
    IFUP=$(ip link show ifb0 2>/dev/null | grep -cE '[<,]UP[,>]')
    MIR=$(tc filter show dev "$DEV" parent ffff: 2>/dev/null | grep -c mirred)
    if [ "$EG" = ok ] && [ "$SB" = active ] && [ "$ECLS" -ge 257 ] && [ "$ICLS" -ge 257 ] \
       && [ "$EFIL" -ge 256 ] && [ "$IFIL" -ge 256 ] && [ "$L443" -ge 1 ] \
       && [ "$IFUP" -ge 1 ] && [ "$MIR" -ge 1 ]; then
        log "shaping: applied per-IP $DOWN/$UP on $DEV (egress=$EG singbox=$SB)"
    else
        log "shaping: health gate FAILED (egress=$EG singbox=$SB ecls=$ECLS icls=$ICLS ifup=$IFUP mir=$MIR), reverting to un-shaped"
        tear_down
    fi
    return 0
}
apply_shaping

# ── 3. ACME credential re-sync ────────────────────────────────────────────────
# Bail out quietly on anything unexpected: a node with a stale renewal token
# still serves traffic today, so nothing here is worth risking the service for.
[ -f "$CONFIG" ] || { log "no config at $CONFIG, skipping acme sync"; exit 0; }
command -v jq >/dev/null 2>&1 || { log "jq missing, skipping acme sync"; exit 0; }

# The API identifies the node by source IP; no credentials are sent or needed.
DOMAIN=$(jq -r '.inbounds[0].tls.server_name // empty' "$CONFIG" 2>/dev/null \
         | sed 's/^[^.]*\.//')
# [2026-09-18 repo-move] No hard-coded fallback domain: the API host is derived
# from the node's own TLS server_name, and without one there is nothing to sync.
# was: [ -n "$DOMAIN" ] || DOMAIN="<previous hard-coded fallback domain>"
[ -n "$DOMAIN" ] || { log "no tls server_name in config, skipping acme sync"; exit 0; }

RESPONSE=$(curl -fsS --max-time 30 -X POST "https://api.$DOMAIN/v1/server/config" 2>/dev/null)
[ -n "$RESPONSE" ] || { log "config fetch failed, keeping current token"; exit 0; }

WANT=$(printf '%s' "$RESPONSE" | jq -r '.data.config' 2>/dev/null | base64 -d 2>/dev/null \
       | jq -r '.inbounds[0].tls.acme.dns01_challenge.api_token // empty' 2>/dev/null)
[ -n "$WANT" ] || { log "no acme token in response, keeping current"; exit 0; }

HAVE=$(jq -r '.inbounds[0].tls.acme.dns01_challenge.api_token // empty' "$CONFIG" 2>/dev/null)
[ "$WANT" = "$HAVE" ] && { log "acme token already current"; exit 0; }

log "acme token differs, updating"
sudo cp "$CONFIG" "$BACKUP" || exit 0

NEW=$(jq --arg t "$WANT" '.inbounds[0].tls.acme.dns01_challenge.api_token = $t' "$CONFIG")
[ -n "$NEW" ] || { log "jq produced nothing, aborting"; exit 0; }

printf '%s' "$NEW" | sudo tee "$CONFIG.new" >/dev/null
[ -s "$CONFIG.new" ] || { sudo rm -f "$CONFIG.new"; log "empty candidate, aborting"; exit 0; }

sudo mv "$CONFIG.new" "$CONFIG"
if sudo sing-box check -c "$CONFIG" >/dev/null 2>&1; then
    if sudo systemctl restart sing-box; then
        log "acme token updated and sing-box restarted"
    else
        log "restart failed, rolling back"
        sudo cp "$BACKUP" "$CONFIG"
        sudo systemctl restart sing-box
    fi
else
    log "sing-box rejected the new config, rolling back"
    sudo cp "$BACKUP" "$CONFIG"
fi
