#!/usr/bin/env bash
# Fuzz the request parser, the server and WebSocket frames, see tests/fuzz.d.
#
#   tests/fuzz.sh zzuf [parse|serve|ws] [runs]  mutate the seeds with zzuf
#   tests/fuzz.sh libfuzzer [seconds]           coverage guided, parser only, ldc2
#
# Work files and crashes land in .fuzz/. DC picks the compiler (ldc2 or dmd).
set -euo pipefail
cd "$(dirname "$0")/.."

DC=${DC:-ldc2}
JOBS=${JOBS:-$(nproc)}
mkdir -p .fuzz

case "${1:-zzuf}" in
zzuf)
    target=${2:-parse}
    runs=${3:-$([ "$target" = serve ] && echo 300 || echo 20000)}
    "$DC" -g -O1 -Isource tests/fuzz.d source/ddhttpd/*.d -of=.fuzz/fuzz -od=.fuzz/obj
    .fuzz/fuzz seeds .fuzz/corpus
    failed=0
    for seed in .fuzz/corpus/*; do
        echo "== $seed"
        # Seed as a file argument, stdin would reach the first run only
        if ! zzuf -q -x -I "^\.fuzz/corpus/" -s "0:$runs" -r 0.001:0.03 -T 10 -j "$JOBS" \
            .fuzz/fuzz "$target" "$seed"; then
            failed=1
        fi
    done
    if [ $failed -ne 0 ]; then
        echo "Failures above. Rebuild an input with:"
        echo "  zzuf -i -s SEED -r RATIO cat < SEEDFILE > input && .fuzz/fuzz $target < input"
        exit 1
    fi
    echo "No failures."
    ;;
libfuzzer)
    seconds=${2:-300}
    ldc2 -g -O2 -fsanitize=fuzzer -d-version=LibFuzzer -Isource tests/fuzz.d \
        source/ddhttpd/*.d -of=.fuzz/fuzz-libfuzzer -od=.fuzz/objlf
    "$DC" -g -O1 -Isource tests/fuzz.d source/ddhttpd/*.d -of=.fuzz/fuzz -od=.fuzz/obj
    .fuzz/fuzz seeds .fuzz/corpus
    mkdir -p .fuzz/learned .fuzz/crashes
    # Workers write their logs to the current directory
    cd .fuzz
    ./fuzz-libfuzzer -max_total_time="$seconds" -max_len=4096 \
        -artifact_prefix=crashes/ -jobs="$JOBS" -workers="$JOBS" learned corpus
    ;;
*)
    sed -n '2,8p' "$0"
    exit 2
    ;;
esac
