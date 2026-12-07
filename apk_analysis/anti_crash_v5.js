// 黔农云 - Frida 17.x 兼容脚本 v5
console.log("[Anti] Script loaded");

// 使用 Frida 17.x 新 API
var libc = Process.findModuleByName("libc.so");
if (libc) {
    console.log("[Anti] libc.so @ " + libc.base);
    var ptrace = libc.findExportByName("ptrace");
    console.log("[Anti] ptrace = " + ptrace);
    if (ptrace) {
        Interceptor.attach(ptrace, {
            onEnter: function(args) {
                console.log("[Anti] ptrace called, req=" + args[0].toInt32());
            },
            onLeave: function(retval) {
                console.log("[Anti] ptrace return=" + retval);
            }
        });
        console.log("[Anti] ptrace hooked");
    }
} else {
    console.log("[Anti] libc.so not found, trying enumerateModules");
    var modules = Process.enumerateModules();
    for (var i = 0; i < modules.length; i++) {
        if (modules[i].name === "libc.so") {
            console.log("[Anti] Found libc at " + modules[i].base);
        }
    }
}

// 监控关键库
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

console.log("[Anti] Done");
