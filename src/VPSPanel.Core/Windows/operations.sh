#!/bin/bash
# Independent systemd job. Arguments are supplied by the authenticated desktop session.
set -Eeuo pipefail
umask 077
action=$1 job=$2 mode=$3 service=$4 source=$5 sha=$6 version=$7 old_version=$8 port=$9
[[ $job =~ ^/var/tmp/vpspanel-job\.[A-Za-z0-9]{10}$ ]]
[[ $service =~ ^[A-Za-z0-9][A-Za-z0-9@_.-]{0,100}$ ]]
cd "$job"
id=$(basename "$job" | cut -d. -f2)
units=/etc/systemd/system
live=/var/lib/vpspanel
timer=vpspanel-deadline-$id
boot=vpspanel-recover-$id
runner=vpspanel-ops-$id
x=$(basename "$service" .service)
[[ $mode != init ]] || x=vpspanel-restored-xray
r=vpspanel-relay
[[ $x != vpspanel-restored-xray ]] || r=vpspanel-restored-relay
drop=$units/$x.service.d/90-vpspanel-operations.conf
record(){ printf '%s\n' "$1" >>events; }
receipt(){
    local status=$1 line=0
    if [[ -f failed-step ]];then read -r line <failed-step || :;fi
    [[ $line =~ ^[0-9]+$ ]] || line=0
    # Keep only a nonsensitive receipt in /run when the desktop disconnects.
    local out=/run/vpspanel-job-$id.receipt
    { printf '%s %s\n' "$status" "$line";if [[ -f events ]];then cat events;fi; } >"$out.new"
    if [[ $status != rollback-error ]];then cd /;rm -rf -- "$job" "/var/tmp/vpspanel-ops.$id";fi
    mv -f "$out.new" "$out"
}
remove_guard(){
    systemctl stop "$timer.timer" >/dev/null 2>&1 || :
    if [[ -e "$units/$boot.service" ]]; then
        systemctl disable "$boot.service" >/dev/null 2>&1 || :
        rm -f -- "$units/$boot.service"
        systemctl daemon-reload
    fi
}
rollback(){
    if [[ -e mutation ]];then
        if [[ $mode == upgrade ]]; then
            relay_path=$(cat relay-path);relay_dir=$(dirname "$relay_path")
            if [[ -e previous ]];then
                install -m 0755 previous "$relay_dir/.relay-revert-$id" || return 1
                mv -Tf "$relay_dir/.relay-revert-$id" "$relay_path" || return 1
                cmp -s previous "$relay_path" || return 1
                systemctl restart "$r" || return 1
                systemctl is-active --quiet "$r" || return 1
            fi
            rm -f -- "$relay_dir/.relay-new-$id"
        else
            if [[ -e owns-relay ]];then systemctl disable --now "$r" >/dev/null 2>&1 || :; rm -f -- "$units/$r.service";fi
            if [[ $mode == init && -e owns-xray ]];then systemctl disable --now "$x" >/dev/null 2>&1 || :; rm -f -- "$units/$x.service";fi
            if [[ -e owns-drop ]];then rm -f -- "$drop";fi
            if [[ -e owns-drop-dir ]];then rmdir "$(dirname "$drop")" 2>/dev/null || :;fi
            systemctl daemon-reload || return 1
            if [[ $mode == adopt && -e switched ]];then systemctl restart "$x" || return 1;systemctl is-active --quiet "$x" || return 1;fi
            if [[ -e owns-live ]];then rm -rf -- "$live";fi
        fi
    fi
    remove_guard
}
finish_failure(){
    trap - ERR EXIT
    exec 8<"$job";flock 8
    if [[ -d "$job" ]];then
        if rollback;then if [[ -e mutation ]];then receipt rolled-back;else receipt prepare;fi
        else receipt rollback-error;fi
    fi
}
if [[ $action == timeout ]];then
    exec 8<"$job";flock 8
    [[ -d "$job" ]] || exit 0
    systemctl kill --signal=SIGKILL "$runner.service" >/dev/null 2>&1 || :
    if rollback;then receipt rolled-back;else receipt rollback-error;fi
    exit 0
fi
[[ $action == run ]]
exec 7</var/lib
flock -n 7 || { receipt busy;exit 0; }
trap 'printf "%s\n" "$LINENO" >failed-step' ERR
trap finish_failure EXIT
record hash-verified
chmod 0755 relay
[[ "$(./relay version)" == "VPSPanel.Relay $version" ]]
if [[ $mode == upgrade ]];then
    exec 6>"$live/publication.lock";flock -n 6 || { receipt busy;trap - EXIT;exit 0; }
    if [[ -e "$live/transaction.json" || -e "$live/request.json" || -e /var/lib/vpspanel-releases/pending ]];then receipt busy;trap - EXIT;exit 0;fi
    systemctl is-active --quiet "$r"
    pid=$(systemctl show --property=MainPID --value "$r")
    relay_path="$live/relay"
    if [[ ! "/proc/$pid/exe" -ef "$relay_path" ]];then relay_path=/usr/local/bin/vpspanel-relay;fi
    [[ "/proc/$pid/exe" -ef "$relay_path" && "$("$relay_path" version)" == "VPSPanel.Relay $old_version" ]]
    relay_dir=$(dirname "$relay_path");printf '%s\n' "$relay_path" >relay-path
    cp -p -- "$relay_path" previous
else
    [[ ! -e "$live" && ! -L "$live" ]]
    for u in "$r";do [[ -z "$(systemctl show --property=FragmentPath --value "$u")" && -z "$(systemctl show --property=DropInPaths --value "$u")" ]];done
    if [[ $mode == adopt ]];then
        systemctl is-active --quiet "$x"
        xp=$(systemctl show --property=MainPID --value "$x")
        origin="/proc/$xp/root$source"
        [[ -f "$origin" && "$(sha256sum "$origin" | cut -d' ' -f1)" == "$sha" ]]
        [[ ! -e "$drop" && ! -L "$drop" ]]
        # Reuse the existing Xray executable, identity and working directory.
        kernel=$(readlink -f "/proc/$xp/exe") || kernel=$(tr '\000' '\n' <"/proc/$xp/cmdline" | head -1)
        [[ "$kernel" -ef "/proc/$xp/exe" ]]
        [[ "$kernel" =~ ^/[A-Za-z0-9_./+-]+$ ]]
    else
        [[ $mode == init && -z "$(systemctl show --property=FragmentPath --value "$x")" && -z "$(systemctl show --property=DropInPaths --value "$x")" ]]
        [[ -z "$(ss -H -lnt "sport = :$port")" ]]
    fi
    mkdir -m 0700 candidate
    for f in xray relay;do install -m 0755 "$f" candidate/;done
    for f in geoip.dat geosite.dat;do install -m 0644 "$f" candidate/;install -m 0600 "$f" "candidate/relay-$f";done
    for f in source.json portable.json panel.json plan.json;do install -m 0600 "$f" candidate/;done
    [[ "$(candidate/xray version | head -1)" == "Xray 26.10.31 "* ]]
    candidate/relay operations-prepare "$job/candidate" >/dev/null
    record static-ok
    if [[ $mode == adopt ]];then
        # Publication checks the actual running executable against relay.json.
        candidate/relay operations-kernel "$job/candidate" "$kernel"
        mkdir -m 0755 candidate/dns-assets
        cp candidate/{geoip.dat,geosite.dat} candidate/dns-assets/
        touch candidate/operations-origin
    fi
fi
# The independent boot unit also restores an unconfirmed transaction after a reboot.
cat >"$units/$boot.service" <<UNIT
[Unit]
Description=Recover pending VPSPanel transaction
After=local-fs.target
[Service]
Type=oneshot
ExecStart=/bin/bash $job/ops.sh timeout $job $mode $x - - $version - 0
[Install]
WantedBy=multi-user.target
UNIT
chmod 0644 "$units/$boot.service"
systemctl daemon-reload
systemctl enable "$boot.service" >/dev/null
systemd-run --quiet --collect --unit="$timer" --on-active=5min --timer-property=AccuracySec=1s /bin/bash "$job/ops.sh" timeout "$job" "$mode" "$x" - - "$version" - 0
record watchdog-armed
touch mutation
if [[ $mode == upgrade ]];then
    install -m 0755 relay "$relay_dir/.relay-new-$id"
    mv -Tf "$relay_dir/.relay-new-$id" "$relay_path"
    systemctl restart "$r"
else
    touch owns-live
    mv -T candidate "$live"
    if [[ $mode == init ]];then
        touch owns-xray
        cat >"$units/$x.service" <<UNIT
[Unit]
Description=VPSPanel managed Xray
After=network-online.target
[Service]
Type=exec
WorkingDirectory=$live
Environment=XRAY_LOCATION_ASSET=$live
ExecStart=$live/xray run -c $live/xray.json
Restart=on-failure
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
    else
        if [[ ! -d "$(dirname "$drop")" ]];then touch owns-drop-dir;mkdir -m 0755 "$(dirname "$drop")";fi
        touch owns-drop
        cat >"$drop" <<UNIT
[Service]
LoadCredential=config.json:$live/xray.json
BindReadOnlyPaths=$live/dns-assets:/run/vpspanel-ops-geo
Environment=XRAY_LOCATION_ASSET=/run/vpspanel-ops-geo
ExecStart=
ExecStart=$kernel run -c %d/config.json
UNIT
        # Clear any prior config.json credential while retaining unrelated credentials.
        if systemctl show "$x" -p LoadCredential --value | tr ' ' '\n' | grep -q '^config.json:';then
            other=$(systemctl show "$x" -p LoadCredential --value | tr ' ' '\n' | grep -v '^config.json:' || :)
            { printf '[Service]\nLoadCredential=\n';while IFS= read -r spec;do [[ -z "$spec" ]] || printf 'LoadCredential=%s\n' "$spec";done <<< "$other";tail -n +2 "$drop"; } >drop.new
            install -m 0644 drop.new "$drop"
        fi
        chmod 0644 "$drop"
    fi
    touch owns-relay
    cat >"$units/$r.service" <<UNIT
[Unit]
Description=VPSPanel managed Relay
After=$x.service
[Service]
Type=exec
WorkingDirectory=$live
ExecStart=$live/relay serve $live
Restart=on-failure
RestartSec=1
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
    chmod 0644 "$units/$r.service"
    if [[ $mode == init ]];then chmod 0644 "$units/$x.service";fi
    systemctl daemon-reload
    touch switched
    systemctl restart "$x"
    systemctl start "$r"
fi
# Verify the new process, two fresh snapshots, healthy configured exits and listener.
systemctl is-active --quiet "$x" "$r"
pid=$(systemctl show --property=MainPID --value "$r")
if [[ $mode != upgrade ]];then relay_path="$live/relay";fi
[[ "/proc/$pid/exe" -ef "$relay_path" && "$("$relay_path" version)" == "VPSPanel.Relay $version" ]]
record process-ok
"$relay_path" operations-health "$live"
record samples-ok
if [[ $mode == init ]];then [[ -n "$(ss -H -lntp "sport = :$port" | grep "pid=$(systemctl show --property=MainPID --value "$x"),")" ]];fi
if [[ $mode == adopt ]];then
    pid=$(systemctl show --property=MainPID --value "$x")
    cmp -s "/proc/$pid/root/run/credentials/$x.service/config.json" "$live/xray.json"
fi
if [[ $mode != upgrade ]];then systemctl enable "$r" >/dev/null;fi
if [[ $mode == init ]];then systemctl enable "$x" >/dev/null;fi
exec 8<"$job";flock 8
remove_guard
trap - EXIT
receipt ok
