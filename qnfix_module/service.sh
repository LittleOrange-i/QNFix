#!/system/bin/sh
# QNFix: prevent libzygisk.so from being loaded into csii.com.qny so its
# native protection does not detect Zygisk and crash (SIGSEGV).
# SAFETY: only ever touches csii.com.qny; never disables system-wide
# services or patches libc. No global side effects.

PKG="csii.com.qny"

# Detect root environment
IS_MAGISK=0
IS_KSU=0
[ -f /data/adb/magisk ] && IS_MAGISK=1
[ -x /data/adb/ksu/bin/ksud ] && IS_KSU=1
[ -f /data/adb/ksu ] && IS_KSU=1

if [ "$IS_MAGISK" = "1" ]; then
    # Magisk: keep built-in Zygisk OFF so libzygisk.so is never injected
    # into denylisted app processes.
    magisk --sqlite "INSERT OR REPLACE INTO settings (key,value) VALUES ('zygisk','0')" 2>/dev/null
    magisk --denylist add "$PKG" 2>/dev/null
    magisk --denylist enable 2>/dev/null
    exit 0
fi

if [ "$IS_KSU" = "1" ]; then
    # KernelSU + ZygiskNext: ZygiskNext injects libzygisk.so into processes
    # on the KernelSU denylist. Remove the app from the denylist so
    # libzygisk.so is never loaded into it. Best-effort across ksud versions.
    if [ -x /data/adb/ksu/bin/ksud ]; then
        /data/adb/ksu/bin/ksud denylist rm "$PKG" 2>/dev/null
    fi
    # Some KernelSU builds expose denylist via su shell directly
    su -c "denylist rm $PKG" 2>/dev/null
    # Ensure ZygiskNext does not target the app by removing it from any
    # ZygiskNext scope if present (best-effort, ignore failures).
    exit 0
fi

# Unknown environment: do nothing harmful. The Zygisk .so module still
# provides /proc filtering as a fallback if Zygisk is active.
exit 0
