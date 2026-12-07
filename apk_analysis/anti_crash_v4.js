// 黔农云 - 简化版 native 反闪退脚本 v4
// 兼容 qjs 运行时

var ptrace = Module.findExportByName("libc.so", "ptrace");
if (ptrace) {
    Interceptor.attach(ptrace, {
        onEnter: function(args) {
            console.log("[Anti] ptrace called");
        }
    });
    console.log("[Anti] ptrace hooked");
}

var open = Module.findExportByName("libc.so", "open");
if (open) {
    Interceptor.attach(open, {
        onEnter: function(args) {
            try {
                var path = args[0].readCString();
                if (path && (path.indexOf("su") !== -1 || path.indexOf("magisk") !== -1 || path.indexOf("xposed") !== -1)) {
                    console.log("[Anti] open: " + path);
                }
            } catch(e) {}
        }
    });
    console.log("[Anti] open hooked");
}

var access = Module.findExportByName("libc.so", "access");
if (access) {
    Interceptor.attach(access, {
        onEnter: function(args) {
            try {
                var path = args[0].readCString();
                if (path && (path.indexOf("su") !== -1 || path.indexOf("magisk") !== -1 || path.indexOf("xposed") !== -1)) {
                    console.log("[Anti] access: " + path);
                }
            } catch(e) {}
        }
    });
    console.log("[Anti] access hooked");
}

// 监控关键库
var libs = ["libDexHelper.so", "libdexjni.so", "libzxprotect.so"];
for (var i = 0; i < libs.length; i++) {
    var mod = Process.findModuleByName(libs[i]);
    if (mod) {
        console.log("[Anti] " + libs[i] + " @ " + mod.base);
    }
}

console.log("[Anti] Script loaded");
