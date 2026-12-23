#!/usr/bin/env bash
# Contract: the release archive and install.sh, end to end, without a network and without root:
#   package a built binary as a release does, serve the files from a directory and let
#   install.sh install them below a temporary root.
#   Usage: tests/release/run.sh [--binary PATH]
#     --binary  the nft-geoblock binary to package (default target/debug/nft-geoblock, built
#               when absent); it must run on this machine
#   Steps:
#     package   scripts/package-release.sh twice: the archive holds exactly the documented
#               entries with their modes, owned by 0:0, and the second archive is the same
#               bytes. Every relative link of its Markdown documents leads to a file of the
#               archive, and to a heading of that file when it names one.
#     install   install.sh (NFT_GEOBLOCK_BASE_URL=file://...) --root ROOT --json: one ok
#               document; the binary behind ROOT/usr/local/nft-geoblock/current is the
#               packaged one; the six units and the configuration template are there.
#     again     a second run changes nothing (every file `unchanged`, the configuration
#               `keep`).
#     checksum  an archive that differs from SHA256SUMS, and a SHA256SUMS that does not list
#               the archive: exit 1 with the reason, and the root is not even created.
#     help      `--help` prints the help of `admin install` and claims no installation.
#     machine   a machine no release is built for: exit 2 before anything is downloaded.
#   Outputs: one line per step on stderr, then one JSON line on stdout
#     {"suite":"release","ok":bool,"steps":[{"name","ok","detail"}]}. Exit 0 only when every
#     step holds; the run stops at the first failing step.
#   Must not: write outside a temporary directory (and target/ when it builds), need root or
#     a network, install anything on this host (install.sh runs with --root or --help).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${root}"
binary=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --binary) binary="${2:-}"; shift 2 ;;
        *) echo '{"suite":"release","ok":false,"error":{"code":"usage"}}'; exit 2 ;;
    esac
done
if [[ -z "${binary}" ]]; then
    binary="${root}/target/debug/nft-geoblock"
    [[ -x "${binary}" ]] || cargo +1.100.1 build --locked -p nft-geoblock >&2
fi
binary="$(realpath -e -- "${binary}")"

work="$(mktemp -d /tmp/ngbt-release.XXXXXX)"
trap 'rm -rf -- "${work}"' EXIT

steps=()
failed=0
# note <name> <ok: true|false> <detail>: record one step.
note() {
    local name="$1" ok="$2" detail="$3"
    printf '%-4s %-8s %s\n' "$([[ "${ok}" == true ]] && echo ok || echo FAIL)" "${name}" "${detail}" >&2
    steps+=("$(python3 -c 'import json, sys
print(json.dumps({"name": sys.argv[1], "ok": sys.argv[2] == "true", "detail": sys.argv[3]}))' \
        "${name}" "${ok}" "${detail}")")
    [[ "${ok}" == true ]] || failed=1
}
finish() {
    local joined
    joined="$(IFS=,; printf '%s' "${steps[*]}")"
    printf '{"suite":"release","ok":%s,"steps":[%s]}\n' \
        "$([[ "${failed}" -eq 0 ]] && echo true || echo false)" "${joined}"
    exit "${failed}"
}
# js <expression over d>...: judge the JSON document on stdin; prints the reason when false.
js() {
    python3 -c 'import json, sys
d = json.load(sys.stdin)
for expression in sys.argv[1:]:
    if not eval(expression):
        print("false: " + expression)
        sys.exit(1)' "$@"
}

case "$(uname -m)" in
    x86_64 | amd64) target=x86_64-unknown-linux-musl ;;
    aarch64 | arm64) target=aarch64-unknown-linux-musl ;;
    *) note package false "no release target for $(uname -m)"; finish ;;
esac
archive="nft-geoblock-${target}.tar.gz"
version="$("${binary}" version --json | python3 -c 'import json, sys
print(json.load(sys.stdin)["data"]["version"])')"

# package
package() {
    local top="nft-geoblock-${version}-${target}" expected listed
    scripts/package-release.sh --target "${target}" --binary "${binary}" --out "${work}/dist" \
        > "${work}/archive-path" || return 1
    [[ "$(cat "${work}/archive-path")" == "${work}/dist/${archive}" ]] \
        || { echo "unexpected archive path: $(cat "${work}/archive-path")"; return 1; }
    expected="$(
        {
            printf 'drwxr-xr-x 0/0 %s/\n' "${top}" "${top}/config" "${top}/config/systemd" "${top}/docs"
            printf -- '-rwxr-xr-x 0/0 %s\n' "${top}/nft-geoblock"
            printf -- '-rw-r--r-- 0/0 %s\n' "${top}/AGENTS.md" "${top}/CONTRIBUTING.md" \
                "${top}/LICENSE" "${top}/README.md" "${top}/config/config.toml"
            local file
            for file in docs/*.md config/systemd/*; do
                printf -- '-rw-r--r-- 0/0 %s\n' "${top}/${file}"
            done
        } | LC_ALL=C sort
    )"
    listed="$(tar -tvzf "${work}/dist/${archive}" --numeric-owner | awk '{ print $1, $2, $NF }' | LC_ALL=C sort)"
    [[ "${listed}" == "${expected}" ]] || {
        echo "archive entries differ:"
        diff <(printf '%s\n' "${expected}") <(printf '%s\n' "${listed}")
        return 1
    }
    # A reader of the archive has nothing but the archive: no link may lead out of it.
    mkdir "${work}/unpacked" && tar -xzf "${work}/dist/${archive}" -C "${work}/unpacked" || return 1
    python3 - "${work}/unpacked/${top}" << 'PY' || return 1
import pathlib, re, sys

top = pathlib.Path(sys.argv[1])
FENCE = re.compile(r"^```.*?^```", re.M | re.S)


def anchors(path):
    """The anchors GitHub gives the headings of a document."""
    found = set()
    for heading in re.findall(r"^#+ +(.+?) *$", FENCE.sub("", path.read_text()), re.M):
        slug = re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-")
        count = sum(1 for other in found if re.fullmatch(re.escape(slug) + r"(-\d+)?", other))
        found.add(f"{slug}-{count}" if count else slug)
    return found


dead = []
for document in sorted(top.rglob("*.md")):
    for target in re.findall(r"\]\(([^)\s]+)\)", FENCE.sub("", document.read_text())):
        if re.match(r"[a-z][a-z0-9+.-]*:", target):
            continue
        name, _, anchor = target.partition("#")
        linked = (document.parent / name).resolve() if name else document
        if top.resolve() not in linked.parents or not linked.is_file():
            dead.append(f"{document.relative_to(top)}: {target} (no such file in the archive)")
        elif anchor and linked.suffix == ".md" and anchor not in anchors(linked):
            dead.append(f"{document.relative_to(top)}: {target} (no such heading)")
if dead:
    print("dead links in the archive:", *dead, sep="\n")
    sys.exit(1)
PY
    # The same bytes from a second run, whatever the umask and the clock.
    (umask 077 && scripts/package-release.sh --target "${target}" --binary "${binary}" \
        --out "${work}/dist-again" > /dev/null) || return 1
    cmp -s "${work}/dist/${archive}" "${work}/dist-again/${archive}" \
        || { echo "packaging twice gives different archives"; return 1; }
    # What a release publishes next to the archives.
    cp install.sh "${work}/dist/install.sh"
    (cd "${work}/dist" && sha256sum "${archive}" install.sh > SHA256SUMS)
}
if package > "${work}/package.log" 2>&1; then
    note package true "${archive} of ${version}: $(tar -tzf "${work}/dist/${archive}" | wc -l) entries, reproducible"
else
    note package false "$(tail -n 6 "${work}/package.log" | tr '\n' ' ')"
    finish
fi

# installer <dist directory> <install.sh arguments...>: install.sh against a directory.
installer() {
    local dist="$1"
    shift
    NFT_GEOBLOCK_BASE_URL="file://${dist}" sh "${root}/install.sh" "$@"
}

# install
install_step() {
    installer "${work}/dist" --root "${work}/root" --json > "${work}/install.json" \
        2> "${work}/install.err" || return 1
    # Its closing words are about an installation into this host, which this was not.
    grep -q '^checksum ok: ' "${work}/install.err" || { cat "${work}/install.err"; return 1; }
    ! grep -q 'admin install is done' "${work}/install.err" \
        || { echo "install.sh says an installation below a root changed this host"; return 1; }
    js 'd["ok"] is True' 'd["command"] == "admin install"' 'd["data"]["dry_run"] is False' \
        'd["data"]["daemon_reload"] is False' 'len(d["data"]["files"]) == 10' \
        'all(f["action"] == "create" for f in d["data"]["files"])' \
        "d['data']['version'] == '${version}'" \
        "d['data']['release'] == '$(sha256sum "${binary}" | awk '{ print $1 }')'" \
        < "${work}/install.json" || return 1
    cmp -s "${binary}" "${work}/root/usr/local/nft-geoblock/current/bin/nft-geoblock" \
        || { echo "the installed binary is not the packaged one"; return 1; }
    [[ "$(readlink "${work}/root/usr/local/bin/nft-geoblock")" == /usr/local/nft-geoblock/current/bin/nft-geoblock ]] \
        || { echo "the command link points elsewhere"; return 1; }
    diff -r config/systemd "${work}/root/etc/systemd/system" || return 1
    cmp -s config/config.toml "${work}/root/etc/nft-geoblock/config.toml" \
        || { echo "the configuration template differs"; return 1; }
}
if install_step > "${work}/install.log" 2>&1; then
    note install true "install.sh verified ${archive} and installed it below a root"
else
    note install false "$(tail -n 4 "${work}/install.log" | tr '\n' ' ')"
    finish
fi

# again
again() {
    find "${work}/root" -printf '%p %y %m %l\n' | LC_ALL=C sort > "${work}/tree-before"
    installer "${work}/dist" --root "${work}/root" --json | js 'd["ok"] is True' \
        '[f["action"] for f in d["data"]["files"]] == ["unchanged"] * 9 + ["keep"]' || return 1
    find "${work}/root" -printf '%p %y %m %l\n' | LC_ALL=C sort > "${work}/tree-after"
    cmp -s "${work}/tree-before" "${work}/tree-after" || { echo "the tree changed"; return 1; }
}
if again > "${work}/again.log" 2>&1; then
    note again true "a second run changes nothing"
else
    note again false "$(tail -n 4 "${work}/again.log" | tr '\n' ' ')"
    finish
fi

# checksum
checksum() {
    local status
    cp -r "${work}/dist" "${work}/tampered"
    printf 'x' >> "${work}/tampered/${archive}"
    status=0
    installer "${work}/tampered" --root "${work}/root-tampered" --json \
        > "${work}/tampered.out" 2> "${work}/tampered.err" || status=$?
    [[ "${status}" -eq 1 ]] || { echo "a tampered archive: exit ${status}"; return 1; }
    grep -q 'checksum mismatch' "${work}/tampered.err" || { cat "${work}/tampered.err"; return 1; }
    [[ ! -s "${work}/tampered.out" && ! -e "${work}/root-tampered" ]] \
        || { echo "a tampered archive was installed"; return 1; }

    cp -r "${work}/dist" "${work}/unlisted"
    grep -v "${archive}" "${work}/dist/SHA256SUMS" > "${work}/unlisted/SHA256SUMS"
    status=0
    installer "${work}/unlisted" --root "${work}/root-unlisted" --json \
        > /dev/null 2> "${work}/unlisted.err" || status=$?
    [[ "${status}" -eq 1 ]] || { echo "an unlisted archive: exit ${status}"; return 1; }
    grep -q 'does not list' "${work}/unlisted.err" || { cat "${work}/unlisted.err"; return 1; }
    [[ ! -e "${work}/root-unlisted" ]] || { echo "an unlisted archive was installed"; return 1; }
}
if checksum > "${work}/checksum.log" 2>&1; then
    note checksum true "a tampered and an unlisted archive are refused, nothing installed"
else
    note checksum false "$(tail -n 4 "${work}/checksum.log" | tr '\n' ' ')"
    finish
fi

# help: the only call without --root, and it installs nothing
help_step() {
    local flag
    for flag in --help -h; do
        installer "${work}/dist" "${flag}" > "${work}/help.out" 2> "${work}/help.err" || return 1
        grep -q '^Usage: nft-geoblock admin install' "${work}/help.out" \
            || { cat "${work}/help.out"; return 1; }
        ! grep -q 'admin install is done' "${work}/help.err" \
            || { echo "install.sh ${flag} says that admin install is done"; return 1; }
    done
}
if help_step > "${work}/help.log" 2>&1; then
    note help true "the help is printed and nothing else is said to have happened"
else
    note help false "$(tail -n 4 "${work}/help.log" | tr '\n' ' ')"
fi

# machine
machine() {
    local status=0
    mkdir "${work}/fake"
    printf '#!/bin/sh\ncase "$1" in -s) echo Linux ;; *) echo riscv64 ;; esac\n' > "${work}/fake/uname"
    chmod 0755 "${work}/fake/uname"
    # A base URL that cannot be read: reaching the download would fail with exit 1.
    PATH="${work}/fake:${PATH}" NFT_GEOBLOCK_BASE_URL="file://${work}/absent" \
        sh "${root}/install.sh" --root "${work}/root-machine" 2> "${work}/machine.err" || status=$?
    [[ "${status}" -eq 2 ]] || { echo "exit ${status}"; cat "${work}/machine.err"; return 1; }
    grep -q 'no release is built for riscv64' "${work}/machine.err" || { cat "${work}/machine.err"; return 1; }
    [[ ! -e "${work}/root-machine" ]]
}
if machine > "${work}/machine.log" 2>&1; then
    note machine true "an unsupported machine is told to build from source, exit 2"
else
    note machine false "$(tail -n 4 "${work}/machine.log" | tr '\n' ' ')"
fi
finish
