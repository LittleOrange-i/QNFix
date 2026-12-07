// 黔农云 - 纯 native 反闪退脚本 v3
// 修复 qjs 兼容性

var hooked = false;

function hookAll() {
    if (hooked) return;
    hooked = true;

    // Hook ptrace - 防 anti-debug
    var ptrace = Module.findExportByName("libc.so", "ptrace");
    if (ptrace) {
        Interceptor.attach(ptrace, {
            onEnter: function(args) {
                console.log("[Anti] ptrace called, req=" + args[0].toInt32());
            },
            onLeave: function(retval) {
                retval.replace(0);
                console.log("[Anti] ptrace blocked, return 0");
            }
        });
        console.log("[Anti] ptrace hooked");
    }

    // Hook open
    var open = Module.findExportByName("libc.so", "open");
    if (open) {
        Interceptor.attach(open, {
            onEnter: function(args) {
                try {
                    var path = args[0].readCString();
                    if (path) {
                        var blocked = ["/system/bin/su", "/system/xbin/su", "magisk", "xposed", "busybox", "/data/adb/"];
                        for (var i = 0; i < blocked.length; i++) {
                            if (path.indexOf(blocked[i]) !== -1) {
                                console.log("[Anti] open blocked: " + path);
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

    // Hook access
    var access = Module.findExportByName("libc.so", "access");
    if (access) {
        Interceptor.attach(access, {
            onEnter: function(args) {
                try {
                    var path = args[0].readCString();
                    if (path) {
                        var blocked = ["/system/bin/su", "/system/xbin/su", "magisk", "xposed", "busybox"];
                        for (var i = 0; i < blocked.length; i++) {
                            if (path.indexOf(blocked[i]) !== -1) {
                                console.log("[Anti] access blocked: " + path);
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

    // Hook fopen
    var fopen = Module.findExportByName("libc.so", "fopen");
    if (fopen) {
        Interceptor.attach(fopen, {
            onEnter: function(args) {
                try {
                    var path = args[0].readCString();
                    if (path) {
                        var blocked = ["/system/bin/su", "/system/xbin/su", "magisk", "xposed"];
                        for (var i = 0; i < blocked.length; i++) {
                            if (path.indexOf(blocked[i]) !== -1) {
                                console.log("[Anti] fopen blocked: " + path);
                                args[0] = Memory.allocUtf8String("/dev/null");
                                break;
                            }
                        }
                    }
                } catch(e) {}
            }
        });
    }

    // Hook __system_property_get
    var propGet = Module.findExportByName("libc.so", "__system_property_get");
    if (propGet) {
        Interceptor.attach(propGet, {
            onEnter: function(args) {
                try {
                    var name = args[0].readCString();
                    if (name) {
                        console.log("[Anti] prop_get: " + name);
                    }
                } catch(e) {}
            }
        });
    }

    console.log("[Anti] All native hooks installed!");
}

hookAll();

// 监控关键库加载
var checkLibs = function() {
    var libs = ["libDexHelper.so", "libdexjni.so", "libzxprotect.so"];
    for (var i = 0; i < libs.length; i++) {
        var mod = Process.findModuleByName(libs[i]);
        if (mod) {
            console.log("[Anti] " + libs[i] + " @ " + mod.base + " size=" + mod.size);
            var exports = mod.enumerateExports();
            for (var j = 0; j < exports.length; j++) {
                console.log("[Anti]   export: " + exports[j].name + " @ " + exports[j].address);
            }
        }
    }
};

checkLibs();

var interval = setInterval(function() {
    checkLibs();
}, 200);

setTimeout(function() { clearInterval(interval); }, 20000);

console.log("[Anti] Native script loaded");
