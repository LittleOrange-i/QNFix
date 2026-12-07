// 黔农云 - /proc/self/maps 拦截脚本 v11
// 拦截文件读取，隐藏 Xposed/root 痕迹

console.log("[Anti] === Script v11 loaded ===");

var libc = Process.findModuleByName("libc.so");
if (!libc) {
    console.log("[Anti] FATAL: libc not found");
} else {
    // Hook read - 拦截 /proc/self/maps 和 /proc/self/status 读取
    var read = libc.findExportByName("read");
    if (read) {
        Interceptor.attach(read, {
            onEnter: function(args) {
                this.fd = args[0].toInt32();
                this.buf = args[1];
                this.count = args[2].toInt32();
            },
            onLeave: function(retval) {
                if (retval.toInt32() > 0 && this.fd > 0) {
                    try {
                        // 读取 /proc/self/status 来检查 TracerPid
                        var content = this.buf.readUtf8String(retval.toInt32());
                        if (content && content.indexOf("TracerPid") !== -1) {
                            console.log("[Anti] /proc/self/status content: " + content);
                            // 修改 TracerPid 为 0
                            var modified = content.replace(/TracerPid:\s*\d+/, "TracerPid:\t0");
                            this.buf.writeUtf8String(modified);
                            console.log("[Anti] TracerPid modified to 0");
                        }
                        if (content && content.indexOf("maps") !== -1) {
                            console.log("[Anti] maps content detected");
                        }
                    } catch(e) {}
                }
            }
        });
        console.log("[Anti] read hooked");
    }

    // Hook open - 记录所有文件打开
    var open = libc.findExportByName("open");
    if (open) {
        Interceptor.attach(open, {
            onEnter: function(args) {
                try {
                    var path = args[0].readCString();
                    if (path) {
                        console.log("[File] open: " + path);
                        // 拦截 root/Xposed 文件
                        if (path.indexOf("/proc/self/maps") !== -1 || 
                            path.indexOf("/proc/self/status") !== -1 ||
                            path.indexOf("/proc/self/task") !== -1) {
                            console.log("[Anti] Allowing proc read: " + path);
                        } else if (path.indexOf("su") !== -1 || path.indexOf("magisk") !== -1 || 
                                   path.indexOf("xposed") !== -1 || path.indexOf("busybox") !== -1) {
                            console.log("[Anti] Blocking: " + path);
                            args[0] = Memory.allocUtf8String("/dev/null");
                        }
                    }
                } catch(e) {}
            }
        });
        console.log("[Anti] open hooked");
    }

    // Hook openat
    var openat = libc.findExportByName("openat");
    if (openat) {
        Interceptor.attach(openat, {
            onEnter: function(args) {
                try {
                    var path = args[1].readCString();
                    if (path) {
                        console.log("[File] openat: " + path);
                        if (path.indexOf("su") !== -1 || path.indexOf("magisk") !== -1 || 
                            path.indexOf("xposed") !== -1) {
                            args[1] = Memory.allocUtf8String("/dev/null");
                        }
                    }
                } catch(e) {}
            }
        });
        console.log("[Anti] openat hooked");
    }

    // Hook __system_property_get
    var propGet = libc.findExportByName("__system_property_get");
    if (propGet) {
        Interceptor.attach(propGet, {
            onEnter: function(args) {
                try {
                    var name = args[0].readCString();
                    if (name) {
                        console.log("[Prop] " + name);
                    }
                } catch(e) {}
            }
        });
        console.log("[Anti] __system_property_get hooked");
    }

    // Hook ptrace - 使用 attach 而非 replace，避免 SIGTRAP
    var ptrace = libc.findExportByName("ptrace");
    if (ptrace) {
        Interceptor.attach(ptrace, {
            onEnter: function(args) {
                console.log("[Anti] ptrace req=" + args[0].toInt32());
            },
            onLeave: function(retval) {
                retval.replace(0);
                console.log("[Anti] ptrace -> 0");
            }
        });
        console.log("[Anti] ptrace hooked");
    }
}

// Hook libDexHelper.so JNI_OnLoad - 使用 attach
function hookDexHelper() {
    var dexHelper = Process.findModuleByName("libDexHelper.so");
    if (dexHelper) {
        console.log("[Anti] libDexHelper.so @ " + dexHelper.base);
        var jniOnLoad = dexHelper.findExportByName("JNI_OnLoad");
        if (jniOnLoad) {
            Interceptor.attach(jniOnLoad, {
                onEnter: function(args) {
                    console.log("[Anti] JNI_OnLoad called");
                },
                onLeave: function(retval) {
                    console.log("[Anti] JNI_OnLoad ret=" + retval);
                }
            });
        }
        return true;
    }
    return false;
}

if (!hookDexHelper()) {
    var interval = setInterval(function() {
        if (hookDexHelper()) clearInterval(interval);
    }, 50);
    setTimeout(function() { clearInterval(interval); }, 10000);
}

console.log("[Anti] === v11 hooks installed ===");
