#!/bin/sh
# Build VMware Workstation 17.6.4's vmmon driver on Linux 7.x (Ubuntu 26.04).
#
#   sh training/lab/vmware_linux/patch_vmmon.sh          # prepares ~/vmware-fix (no sudo)
#   sudo ~/vmware-fix/install-vmmon-fix.sh                # installs it (your step)
#
# VMware's own source (/usr/lib/vmware/modules/source/vmmon.tar) fails to build
# because the kernel no longer reads EXTRA_CFLAGS and renamed two functions:
#   del_timer_sync -> timer_delete_sync, rdmsrl_safe -> rdmsrq_safe.
# This script patches a copy, test-builds it as your user, and writes the
# installer. Nothing of VMware's is stored in git.
set -eu
SRC=/usr/lib/vmware/modules/source/vmmon.tar
[ -f "$SRC.orig" ] && SRC="$SRC.orig"
OUT="$HOME/vmware-fix"
WORK=$(mktemp -d)
mkdir -p "$OUT"
tar -xf "$SRC" -C "$WORK"
cd "$WORK/vmmon-only"
sed -i 's/^EXTRA_CFLAGS := \$(CC_OPTS) \$(INCLUDE)/ccflags-y := $(CC_OPTS) $(INCLUDE)\nEXTRA_CFLAGS := $(ccflags-y)/' Makefile.kernel
grep -rl "del_timer_sync\|rdmsrl_safe" . | xargs sed -i 's/\bdel_timer_sync\b/timer_delete_sync/g; s/\brdmsrl_safe\b/rdmsrq_safe/g'
make -j"$(nproc)" VM_UNAME="$(uname -r)" > "$WORK/build.log" 2>&1 || { tail -30 "$WORK/build.log"; exit 1; }
make clean > /dev/null 2>&1 || true
find . \( -name "*.o" -o -name "*.ko" -o -name "*.mod*" -o -name ".*.cmd" -o -name Module.symvers -o -name modules.order \) -delete
tar -C "$WORK" -cf "$OUT/vmmon-patched.tar" vmmon-only
cp "$SRC" "$OUT/vmmon-original.tar"
cat > "$OUT/install-vmmon-fix.sh" <<'EOS'
#!/bin/bash
# Installs the vmmon source patched for Linux 7.x and rebuilds VMware's drivers.
set -e
SRC=/usr/lib/vmware/modules/source
[ -f "$SRC/vmmon.tar.orig" ] || cp "$SRC/vmmon.tar" "$SRC/vmmon.tar.orig"
cp "$(dirname "$0")/vmmon-patched.tar" "$SRC/vmmon.tar"
vmware-modconfig --console --install-all
lsmod | grep -E '^(vmmon|vmnet)'
EOS
chmod +x "$OUT/install-vmmon-fix.sh"
# vmrun wants libxml2.so.2; Ubuntu 26.04 has only .so.16, VMware ships its own.
cat > "$OUT/vmrun" <<'EOS'
#!/bin/sh
LD_LIBRARY_PATH=/usr/lib/vmware/lib/libxml2.so.2${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH} exec /usr/bin/vmrun "$@"
EOS
chmod +x "$OUT/vmrun"
rm -rf "$WORK"
echo "Ready in $OUT. Install with: sudo $OUT/install-vmmon-fix.sh"
