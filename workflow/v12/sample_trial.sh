#!/bin/sh
set -e

pid=$1
start=$2
year=$3
mode=$4
tag=@LOG_TAG@
frame_message=@LOG_MESSAGE@
deadline=$((start + @TIMEOUT_NS@))
swap=
dlog=

duration() {
    printf '%d.%09d' "$(($1 / 1000000000))" "$(($1 % 1000000000))"
}

emit_log() {
    printf 'OF_M2_DLOG\n%s\nOF_M2_END\n' "$dlog"
}

while :; do
    now=$(date +%s%N)
    left=$((deadline - now))
    [ "$left" -gt 0 ] || break
    if latest=$(timeout "$(duration "$left")" dlogutil -d --pid "$pid" --color never -v threadtime); then
        dlog=$latest
    else
        rc=$?
        if [ "$rc" -eq 124 ]; then
            [ -z "$latest" ] || dlog=$latest
            break
        fi
        exit "$rc"
    fi
    case "$dlog" in
        *TBM_ERROR_OUT_OF_MEMORY*)
            printf 'OF_M2_RESULT=OOM\n'
            emit_log
            exit 0 ;;
    esac
    candidates=$(printf '%s\n' "$dlog" | awk -v pid="$pid" -v tag="$tag" -v needle="$frame_message" '
        $0 ~ ("^[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+[[:alnum:]]/" tag "[[:space:]]+[(]P[[:space:]]*" pid ",") &&
        index($0, needle) { print $1, $2 }
    ')
    while IFS= read -r stamp; do
        [ -n "$stamp" ] || continue
        ns=$(date -d "$year-$stamp" +%s%N)
        ms=$((ns / 1000000))
        frac=$((ns % 1000000))
        if [ "$frac" -gt 500000 ] || { [ "$frac" -eq 500000 ] && [ "$((ms % 2))" -eq 1 ]; }; then
            ms=$((ms + 1))
        fi
        epoch=$((ms * 1000000))
        if [ "$epoch" -ge "$start" ] && [ "$epoch" -le "$deadline" ]; then
            swap=$epoch
            break
        fi
    done <<EOF
$candidates
EOF
    [ -z "$swap" ] || break
    now=$(date +%s%N)
    left=$((deadline - now))
    [ "$left" -gt 0 ] || break
    if [ "$left" -gt 100000000 ]; then left=100000000; fi
    sleep "$(duration "$left")"
done

if [ -z "$swap" ]; then
    printf 'OF_M2_RESULT=TIMEOUT\n'
elif [ "$mode" = frame ]; then
    printf 'OF_M2_RESULT=FRAME %s\n' "$swap"
    # The frame-only warmup retains its existing separate exit flow.
else
    now=$(date +%s%N)
    left=$((swap + @SAMPLE_DELAY_NS@ - now))
    if [ "$left" -gt 0 ]; then sleep "$(duration "$left")"; fi
    sample=$(
        set -e
        date +%s%N
        cat "/proc/$pid/smaps"
        printf 'SYSTEM\n'
        @SYSTEM_PSS@
        printf 'OF_SYSTEM_END\n'
    )
    printf 'OF_M2_RESULT=SAMPLE %s\n%s\n' "$swap" "$sample"
fi
emit_log
