// 黔农云 - 全面反闪退脚本 v6
// 拦截所有 root/Xposed 检测路径

console.log("[Anti] === Script v6 loaded ===");

var libc = Process.findModuleByName("libc.so");
if (!libc) {
    console.log("[Anti] FATAL: libc.so not found");
} else {
    // 1. Hook ptrace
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

    // 2. Hook open - 隐藏 root/Xposed 文件
    var open = libc.findExportByName("open");
    if (open) {
        Interceptor.attach(open, {
            onEnter: function(args) {
                try {
                    var path = args[0].readCString();
                    if (path) {
                        var keywords = ["su", "magisk", "xposed", "busybox", "supersu", "/data/adb/"];
                        for (var i = 0; i < keywords.length; i++) {
                            if (path.indexOf(keywords[i]) !== -1) {
                                console.log("[Anti] open block: " + path);
                                args[0] = Memory.allocUtf8String("/dev/null");
                                break;
                            }
                        }
                    }
                } catch(e) {}
            }
        });
        console.log("[Anti] open hooked");
    }

    // 3. Hook access
    var access = libc.findExportByName("access");
    if (access) {
        Interceptor.attach(access, {
            onEnter: function(args) {
                try {
                    var path = args[0].readCString();
                    if (path) {
                        var keywords = ["su", "magisk", "xposed", "busybox"];
                        for (var i = 0; i < keywords.length; i++) {
                            if (path.indexOf(keywords[i]) !== -1) {
                                console.log("[Anti] access block: " + path);
                                args[0] = Memory.allocUtf8String("/dev/null");
                                break;
                            }
                        }
                    }
                } catch(e) {}
            }
        });
        console.log("[Anti] access hooked");
    }

    // 4. Hook __system_property_get
    var propGet = libc.findExportByName("__system_property_get");
    if (propGet) {
        Interceptor.attach(propGet, {
            onEnter: function(args) {
                try {
                    var name = args[0].readCString();
                    if (name) {
                        console.log("[Anti] prop_get: " + name);
                        // 隐藏 root 相关属性
                        if (name.indexOf("ro.debug") !== -1 || name.indexOf("ro.secure") !== -1) {
                            args[1].writeUtf8String("0");
                        }
                    }
                } catch(e) {}
            }
        });
        console.log("[Anti] __system_property_get hooked");
    }

    // 5. Hook popen
    var popen = libc.findExportByName("popen");
    if (popen) {
        Interceptor.attach(popen, {
            onEnter: function(args) {
                try {
                    var cmd = args[0].readCString();
                    if (cmd && (cmd.indexOf("su") !== -1 || cmd.indexOf("which") !== -1 || cmd.indexOf("mount") !== -1)) {
                        console.log("[Anti] popen block: " + cmd);
                        args[0] = Memory.allocUtf8String("true");
                    }
                } catch(e) {}
            }
        });
        console.log("[Anti] popen hooked");
    }

    // 6. Hook system
    var system = libc.findExportByName("system");
    if (system) {
        Interceptor.attach(system, {
            onEnter: function(args) {
                try {
                    var cmd = args[0].readCString();
                    if (cmd && (cmd.indexOf("su") !== -1 || cmd.indexOf("which") !== -1)) {
                        console.log("[Anti] system block: " + cmd);
                        args[0] = Memory.allocUtf8String("true");
                    }
                } catch(e) {}
            }
        });
        console.log("[Anti] system hooked");
    }

    // 7. Hook fork
    var fork = libc.findExportByName("fork");
    if (fork) {
        Interceptor.attach(fork, {
            onLeave: function(retval) {
                console.log("[Anti] fork -> " + retval);
            }
        });
    }

    // 8. Hook sigaction - 拦截 SIGSEGV handler 注册
    var sigaction = libc.findExportByName("sigaction");
    if (sigaction) {
        Interceptor.attach(sigaction, {
            onEnter: function(args) {
                var sig = args[0].toInt32();
                if (sig === 11) {
                    console.log("[Anti] sigaction SIGSEGV registered");
                }
            }
        });
        console.log("[Anti] sigaction hooked");
    }
}

// 9. Hook libDexHelper.so 的 JNI_OnLoad
function hookDexHelper() {
    var dexHelper = Process.findModuleByName("libDexHelper.so");
    if (dexHelper) {
        console.log("[Anti] libDexHelper.so @ " + dexHelper.base);
        var jniOnLoad = dexHelper.findExportByName("JNI_OnLoad");
        if (jniOnLoad) {
            console.log("[Anti] JNI_OnLoad @ " + jniOnLoad);
            Interceptor.attach(jniOnLoad, {
                onEnter: function(args) {
                    console.log("[Anti] JNI_OnLoad called, skipping detection");
                },
                onLeave: function(retval) {
                    retval.replace(0x10060000); // JNI_VERSION_1_6
                    console.log("[Anti] JNI_OnLoad -> JNI_VERSION_1_6");
                }
            });
        }
        // 列出所有导出
        var exports = dexHelper.enumerateExports();
        for (var i = 0; i < exports.length; i++) {
            console.log("[Anti] export: " + exports[i].name + " @ " + exports[i].address);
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

console.log("[Anti] === All hooks installed ===");
