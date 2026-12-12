#!/usr/bin/env bash
# Builds the WASLA Firecracker guest from pinned inputs and verifies every
# output against guest/IMAGE.json.
#
#   guest/build.sh <out-dir>            build + verify (fails on any mismatch)
#   guest/build.sh <out-dir> --report   build, print digests, verify all but the rootfs
#                                       (only for re-pinning after an agent change)
#
# Inputs, each checked by sha256 before use:
#   - Firecracker release tarball (VMM binary, seccomp JSON, seccompiler-bin)
#   - guest kernel (Firecracker CI vmlinux)
#   - base rootfs (Firecracker CI ubuntu-24.04 squashfs)
#   - guest/rootfs/init and guest/rootfs/agent.py (digests in IMAGE.json)
# Outputs in <out-dir>: firecracker, seccomp.bpf, vmlinux, rootfs.squashfs,
# image.json (the resolved digests, which the VM runner pins).
#
# The rootfs is rebuilt reproducibly (fixed timestamps, no append), so the
# digest in IMAGE.json is checked against a fresh build, not trusted from a
# cache. Needs: curl, sha256sum, node, sudo, unsquashfs/mksquashfs (squashfs-tools).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
out="${1:?usage: guest/build.sh <out-dir> [--report]}"
mode="${2:-verify}"
manifest="$here/IMAGE.json"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
work="$(mktemp -d)"
trap 'sudo rm -rf "$work"' EXIT

field() { node -e 'const m=require(process.argv[1]);const v=process.argv[2].split(".").reduce((o,k)=>o[k],m);process.stdout.write(String(v))' "$manifest" "$1"; }
check() { # check <file> <sha256-hex> <label>
  local got
  got="$(sha256sum "$1" | cut -d' ' -f1)"
  if [ "$got" != "$2" ]; then
    echo "DIGEST MISMATCH: $3 is sha256:$got, pinned sha256:$2" >&2
    exit 1
  fi
  echo "verified $3 sha256:$got"
}
fetch() { # fetch <url> <dest>; cached by digest in $WASLA_GUEST_CACHE when set
  local cache="${WASLA_GUEST_CACHE:-}"
  if [ -n "$cache" ] && [ -f "$cache/$3" ]; then cp "$cache/$3" "$2"; return; fi
  curl -fsSL --retry 3 -o "$2" "$1"
  if [ -n "$cache" ]; then mkdir -p "$cache"; cp "$2" "$cache/$3"; fi
}

# 1. Firecracker (VMM + its default seccomp filter, compiled here)
fetch "$(field firecracker.url)" "$work/fc.tgz" "fc-$(field firecracker.tgzSha256)"
check "$work/fc.tgz" "$(field firecracker.tgzSha256)" "firecracker tarball"
tar -xzf "$work/fc.tgz" -C "$work"
install -m 0555 "$work/$(field firecracker.binary)" "$out/firecracker"
check "$out/firecracker" "$(field firecracker.binarySha256)" "firecracker binary"
check "$work/$(field firecracker.seccompJson)" "$(field firecracker.seccompJsonSha256)" "seccomp filter source"
check "$work/$(field firecracker.seccompiler)" "$(field firecracker.seccompilerSha256)" "seccompiler-bin"
"$work/$(field firecracker.seccompiler)" --input-file "$work/$(field firecracker.seccompJson)" --target-arch "$(field arch)" --output-file "$out/seccomp.bpf"
chmod 0444 "$out/seccomp.bpf"
check "$out/seccomp.bpf" "$(field firecracker.seccompBpfSha256)" "compiled seccomp filter"

# 2. Kernel
fetch "$(field kernel.url)" "$out/vmlinux" "kernel-$(field kernel.sha256)"
chmod 0444 "$out/vmlinux"
check "$out/vmlinux" "$(field kernel.sha256)" "guest kernel"

# 3. Rootfs: pinned base + pinned agent, rebuilt reproducibly
fetch "$(field baseRootfs.url)" "$work/base.squashfs" "rootfs-$(field baseRootfs.sha256)"
check "$work/base.squashfs" "$(field baseRootfs.sha256)" "base rootfs"
check "$here/rootfs/init" "$(field rootfs.files.init)" "guest init"
check "$here/rootfs/agent.py" "$(field rootfs.files.agent)" "guest agent"
sudo unsquashfs -q -n -d "$work/root" "$work/base.squashfs" >/dev/null
sudo install -d -m 0755 -o 0 -g 0 "$work/root/opt/wasla" "$work/root/workspace"
sudo install -m 0555 -o 0 -g 0 "$here/rootfs/init" "$work/root/opt/wasla/init"
sudo install -m 0444 -o 0 -g 0 "$here/rootfs/agent.py" "$work/root/opt/wasla/agent.py"
sudo mksquashfs "$work/root" "$work/rootfs.squashfs" -noappend -comp gzip -b 131072 \
  -mkfs-time 0 -all-time 0 -no-progress -quiet >/dev/null
sudo chown "$(id -u):$(id -g)" "$work/rootfs.squashfs"
install -m 0444 "$work/rootfs.squashfs" "$out/rootfs.squashfs"
rootfs_sha="$(sha256sum "$out/rootfs.squashfs" | cut -d' ' -f1)"
echo "built rootfs sha256:$rootfs_sha"
if [ "$mode" != "--report" ]; then
  check "$out/rootfs.squashfs" "$(field rootfs.sha256)" "rebuilt rootfs"
fi

# 4. Resolved image description for the VM runner (RUNNER_GUEST_DIR)
node -e '
const m = require(process.argv[1]);
const d = (h) => `sha256:${h}`;
const image = {
  backend: "firecracker",
  imageRef: `wasla-guest/${m.baseRootfs.name.split(" ")[0]}-fc${m.firecracker.version}@sha256:${process.argv[3]}`,
  kernelDigest: d(m.kernel.sha256),
  rootfsDigest: d(process.argv[3]),
  vmmDigest: d(m.firecracker.binarySha256),
  vmmSeccompDigest: d(m.firecracker.seccompBpfSha256),
};
require("fs").writeFileSync(process.argv[2], JSON.stringify({ image, bootArgs: m.bootArgs, interpreters: m.interpreters, kernelRelease: m.kernel.release }, null, 2) + "\n");
' "$manifest" "$out/image.json" "$rootfs_sha"
echo "wrote $out/image.json"
