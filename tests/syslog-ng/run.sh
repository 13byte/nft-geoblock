#!/usr/bin/env bash
# Contract: test of config/syslog-ng-nft-geoblock.conf with a real syslog-ng, without the kernel
# and without the host's daemon.
#   Inputs: tests/syslog-ng/kernel-lines.txt (syslog lines: kernel records of every packet shape,
#     both verdicts, the tokens KR/STATIC/OTHER/UNKNOWN, and lines that must not match);
#     SYSLOG_NG (default `syslog-ng` on PATH); GEOBLOCK_BLESS=1 rewrites the expected files.
#   Steps: fill the snippet's source placeholder with a stdin() source and its log directory with
#     a private temporary directory; check the configuration with `--syntax-only`; run syslog-ng
#     in the foreground as the calling user (persist, pid and control files in the temporary
#     directory, TZ fixed at +09:00) until the input ends; parse every produced line as one JSON
#     object, print it with sorted keys and compare with tests/syslog-ng/expected/*.jsonl.
#   Outputs: a diff on stderr when the output differs; exit 0 only when syslog-ng is present,
#     accepts the configuration, exits 0 and produces exactly the expected records.
#   Must not: touch the host's syslog-ng, its configuration or anything outside the temporary
#     directory (and, when blessing, the expected files).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "${here}/../.." && pwd)"
syslog_ng="${SYSLOG_NG:-syslog-ng}"

if ! command -v "${syslog_ng}" >/dev/null 2>&1; then
    printf 'syslog-ng not found (%s); install it (Debian/Ubuntu: syslog-ng-core)\n' "${syslog_ng}" >&2
    exit 1
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/ngbt-syslog-ng.XXXXXX")"
trap 'rm -rf "${work}"' EXIT

snippet="$(<"${root}/config/syslog-ng-nft-geoblock.conf")"
snippet="${snippet//@SYSLOG_NG_SOURCE@/s_nft_geoblock_test}"
snippet="${snippet//\/var\/log\/nft-geoblock\//${work}/logs/}"
printf '%s\n' "${snippet}" >"${work}/snippet.conf"
cat >"${work}/main.conf" <<EOF
@version: 4.2
source s_nft_geoblock_test { stdin(); };
@include "${work}/snippet.conf"
EOF

daemon=(
    "${syslog_ng}" --no-caps --cfgfile="${work}/main.conf"
    --persist-file="${work}/syslog-ng.persist" --pidfile="${work}/syslog-ng.pid"
    --control="${work}/syslog-ng.ctl"
)
if ! "${daemon[@]}" --syntax-only 2>"${work}/syntax.err"; then
    printf 'syslog-ng rejects the configuration:\n' >&2
    cat "${work}/syntax.err" >&2
    exit 1
fi
# stdin() needs a pipe (a regular file cannot be polled); syslog-ng exits at its end.
if ! TZ='<+09>-9' timeout 60 "${daemon[@]}" --foreground --stderr \
    < <(cat "${here}/kernel-lines.txt") 2>"${work}/run.err"; then
    printf 'syslog-ng failed:\n' >&2
    cat "${work}/run.err" >&2
    exit 1
fi

failed=0
for stream in access drop; do
    produced="${work}/logs/${stream}.jsonl"
    expected="${here}/expected/${stream}.jsonl"
    [[ -f "${produced}" ]] || : >"${produced}"
    python3 -c '
import json, sys
for number, line in enumerate(sys.stdin, 1):
    record = json.loads(line)
    if not isinstance(record, dict):
        sys.exit(f"line {number} is not a JSON object")
    print(json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":")))
' <"${produced}" >"${work}/${stream}.sorted"
    if [[ "${GEOBLOCK_BLESS:-}" == "1" ]]; then
        cp "${work}/${stream}.sorted" "${expected}"
    elif ! diff -u "${expected}" "${work}/${stream}.sorted" >&2; then
        printf '%s.jsonl differs from %s\n' "${stream}" "${expected}" >&2
        failed=1
    fi
done
exit "${failed}"
