// 黔农云 - Stalker 追踪脚本 v8
// 追踪 libDexHelper.so 的 JNI_OnLoad 执行流

console.log("[Anti] === Script v8 loaded ===");

var libc = Process.findModuleByName("libc.so");

// Hook 所有文件操作 - 记录所有文件访问
if (libc) {
    var open = libc.findExportByName("open");
    if (open) {
        Interceptor.attach(open, {
            onEnter: function(args) {
                try {
                    var path = args[0].readCString();
                    if (path) {
                        console.log("[File] open: " + path);
                    }
                } catch(e) {}
            }
        });
    }

    var openat = libc.findExportByName("openat");
    if (openat) {
        Interceptor.attach(openat, {
            onEnter: function(args) {
                try {
                    var path = args[1].readCString();
                    if (path) {
                        console.log("[File] openat: " + path);
                    }
                } catch(e) {}
            }
        });
        console.log("[Anti] openat hooked");
    }

    var __open_2 = libc.findExportByName("__open_2");
    if (__open_2) {
        Interceptor.attach(__open_2, {
            onEnter: function(args) {
                try {
                    var path = args[0].readCString();
                    if (path) {
                        console.log("[File] __open_2: " + path);
                    }
                } catch(e) {}
            }
        });
    }

    var read = libc.findExportByName("read");
    if (read) {
        Interceptor.attach(read, {
            onEnter: function(args) {
                var fd = args[0].toInt32();
                if (fd > 0) {
                    console.log("[File] read fd=" + fd);
                }
            }
        });
    }
}

// Hook libDexHelper.so 的所有导出函数
function hookDexHelperExports() {
    var dexHelper = Process.findModuleByName("libDexHelper.so");
    if (dexHelper) {
        console.log("[Anti] libDexHelper.so @ " + dexHelper.base);
        var exports = dexHelper.enumerateExports();
        for (var i = 0; i < exports.length; i++) {
            (function(exp) {
                try {
                    Interceptor.attach(exp.address, {
                        onEnter: function(args) {
                            console.log("[Call] " + exp.name + " args=" + 
                                Array.prototype.join.call(args, function(a) { return a; }));
                        },
                        onLeave: function(retval) {
                            console.log("[Ret] " + exp.name + " -> " + retval);
                        }
                    });
                } catch(e) {
                    console.log("[Hook] Failed to hook " + exp.name + ": " + e);
                }
            })(exports[i]);
        }
        console.log("[Anti] Hooked " + exports.length + " exports");
        return true;
    }
    return false;
}

if (!hookDexHelperExports()) {
    var interval = setInterval(function() {
        if (hookDexHelperExports()) clearInterval(interval);
    }, 50);
    setTimeout(function() { clearInterval(interval); }, 10000);
}

// 也 hook libdexjni.so
function hookDexJniExports() {
    var dexJni = Process.findModuleByName("libdexjni.so");
    if (dexJni) {
        console.log("[Anti] libdexjni.so @ " + dexJni.base);
        var exports = dexJni.enumerateExports();
        for (var i = 0; i < exports.length; i++) {
            (function(exp) {
                try {
                    Interceptor.attach(exp.address, {
                        onEnter: function(args) {
                            console.log("[Call] libdexjni:" + exp.name);
                        }
                    });
                } catch(e) {}
            })(exports[i]);
        }
        return true;
    }
    return false;
}

if (!hookDexJniExports()) {
    var interval2 = setInterval(function() {
        if (hookDexJniExports()) clearInterval(interval2);
    }, 50);
    setTimeout(function() { clearInterval(interval2); }, 10000);
}

console.log("[Anti] === v8 hooks installed ===");
