// 纯 native 脚本 - 不使用 Java bridge
// 拦截所有 root/Xposed 检测函数

var hooked = false;

function hookAll() {
    if (hooked) return;
    hooked = true;

    // Hook ptrace
    var ptrace = Module.findExportByName("libc.so", "ptrace");
    if (ptrace) {
        Interceptor.replace(ptrace, new NativeCallback(function(req, pid, addr, data) {
            console.log("[Anti] ptrace blocked, req=" + req);
            return 0;
        }, 'long', ['int', 'int', 'pointer', 'pointer']));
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
    }

    // Hook __system_property_get - 隐藏 root 相关属性
    var propGet = Module.findExportByName("libc.so", "__system_property_get");
    if (propGet) {
        Interceptor.attach(propGet, {
            onEnter: function(args) {
                try {
                    var name = args[0].readCString();
                    if (name && (name.indexOf("ro.debug") !== -1 || name.indexOf("ro.secure") !== -1)) {
                        console.log("[Anti] prop_get: " + name);
                    }
                } catch(e) {}
            }
        });
    }

    console.log("[Anti] All native hooks installed!");
}

// 立即执行
hookAll();

// 监控 libDexHelper.so 和 libdexjni.so 加载
var checkLibs = function() {
    var libs = ["libDexHelper.so", "libdexjni.so", "libzxprotect.so"];
    for (var i = 0; i < libs.length; i++) {
        var mod = Process.findModuleByName(libs[i]);
        if (mod) {
            console.log("[Anti] " + libs[i] + " loaded at " + mod.base + " size=" + mod.size);
            var exports = mod.enumerateExports();
            for (var j = 0; j < exports.length; j++) {
                console.log("[Anti]   export: " + exports[j].name + " @ " + exports[j].address);
            }
        }
    }
};

checkLibs();

// 持续监控
var interval = setInterval(function() {
    checkLibs();
}, 200);

setTimeout(function() { clearInterval(interval); }, 20000);

console.log("[Anti] Native script loaded, monitoring...");
