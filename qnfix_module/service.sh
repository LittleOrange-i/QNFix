#!/system/bin/sh
# QNFix: keep Magisk built-in Zygisk OFF so libzygisk.so is never loaded into
# csii.com.qny (which would be detected by its native protection and crash).
# ZygiskNext (if installed) still provides Zygisk API for other modules.
magisk --sqlite "INSERT OR REPLACE INTO settings (key,value) VALUES ('zygisk','0')"
# Ensure the app is on the denylist so Magisk unmounts its files from the app namespace.
magisk --denylist add csii.com.qny 2>/dev/null
magisk --denylist enable
