#!/bin/sh
# Generate the two public test patterns in a private asset root.
set -eu
dest=${1:?asset directory required}/fixtures
mkdir -p "$dest"
encode() {
    ffmpeg -nostdin -v error -n -filter_threads 1 -f lavfi -i "$2" -frames:v "$3" \
        -pix_fmt yuv420p -c:v libx264 -threads 1 -preset veryfast -crf 23 \
        -g "$4" -keyint_min "$5" -sc_threshold 0 -f h264 "$dest/$1.h264"
}
encode train-a 'testsrc2=size=160x96:rate=24' 24 24 24
encode v1-held-out 'smptehdbars=size=320x192:rate=24' 48 16 1
(cd "$dest" && sha256sum -c - <<'SUMS'
7bc7d95da9b0d07949bd90bbca261eeb43cdbf9075937a7fd67db15b8a4ab55c  train-a.h264
9d91af984e1b624c548c26994fb5c689bbe85878584826acda9a46de98f06d07  v1-held-out.h264
SUMS
)
