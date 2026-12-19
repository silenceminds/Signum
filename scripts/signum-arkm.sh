#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/signum-agent/build/arkm"
mkdir -p "$OUT"

# Freestanding ARKM-X native object (custom kernel ABI, not Linux)
gcc -std=c11 -Wall -Wextra -ffreestanding -nostdlib -D__ARKM__ \
    -I"$ROOT/signum-agent/include" \
    -c "$ROOT/signum-agent/src/arkm_native.c" \
    -o "$OUT/signum-arkm.o"

echo "[signum-arkm] Built freestanding ARKM-X object: $OUT/signum-arkm.o"

if [[ "${1:-selftest}" == "selftest" ]]; then
    cat > "$OUT/arkm_selftest_main.c" <<'EOF'
#include <stdio.h>
int arkm_signum_selftest(void);
int main(void) {
    int rc = arkm_signum_selftest();
    printf("ARKM_SIGNUM_SELFTEST=%s (rc=%d)\n", rc == 0 ? "PASS" : "FAIL", rc);
    return rc == 0 ? 0 : 1;
}
EOF
    gcc -std=c11 -Wall -Wextra -I"$ROOT/signum-agent/include" \
        "$ROOT/signum-agent/src/arkm_native.c" "$OUT/arkm_selftest_main.c" \
        -o "$OUT/arkm_selftest"
    "$OUT/arkm_selftest"
fi
