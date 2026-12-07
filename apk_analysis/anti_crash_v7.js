// 黔农云 - 深度反闪退脚本 v7
// 使用 Interceptor.replace 完全替换检测函数

console.log("[Anti] === Script v7 loaded ===");

var libc = Process.findModuleByName("libc.so");

// 1. 完全替换 ptrace
if (libc) {
    var ptrace = libc.findExportByName("ptrace");
    if (ptrace) {
        Interceptor.replace(ptrace, new NativeCallback(function() {
            return 0;
        }, 'long', ['int', 'int', 'pointer', 'pointer']));
        console.log("[Anti] ptrace replaced");
    }

    // 2. Hook dlopen - 监控库加载
    var dlopen = libc.findExportByName("dlopen");
    if (dlopen) {
        Interceptor.attach(dlopen, {
            onEnter: function(args) {
                var path = args[0].readCString();
                console.log("[Anti] dlopen: " + path);
            }
        });
        console.log("[Anti] dlopen hooked");
    }

    // 3. Hook android_dlopen_ext
    var androidDlopen = libc.findExportByName("android_dlopen_ext");
    if (androidDlopen) {
        Interceptor.attach(androidDlopen, {
            onEnter: function(args) {
                var path = args[0].readCString();
                console.log("[Anti] android_dlopen_ext: " + path);
            }
        });
        console.log("[Anti] android_dlopen_ext hooked");
    }
}

// 4. 完全替换 libDexHelper.so 的 JNI_OnLoad
function replaceDexHelperJNI() {
    var dexHelper = Process.findModuleByName("libDexHelper.so");
    if (dexHelper) {
        console.log("[Anti] libDexHelper.so @ " + dexHelper.base);
        
        var jniOnLoad = dexHelper.findExportByName("JNI_OnLoad");
        if (jniOnLoad) {
            console.log("[Anti] Replacing JNI_OnLoad @ " + jniOnLoad);
            Interceptor.replace(jniOnLoad, new NativeCallback(function(vm, reserved) {
                console.log("[Anti] JNI_OnLoad replaced, returning JNI_VERSION_1_6");
                return 0x10060000;
            }, 'int', ['pointer', 'pointer']));
        }
        
        // Hook 所有导出函数
        var exports = dexHelper.enumerateExports();
        for (var i = 0; i < exports.length; i++) {
            console.log("[Anti] export: " + exports[i].name + " @ " + exports[i].address);
        }
        return true;
    }
    return false;
}

if (!replaceDexHelperJNI()) {
    var interval = setInterval(function() {
        if (replaceDexHelperJNI()) clearInterval(interval);
    }, 50);
    setTimeout(function() { clearInterval(interval); }, 10000);
}

// 5. Hook libdexjni.so 的 JNI_OnLoad
function replaceDexJniJNI() {
    var dexJni = Process.findModuleByName("libdexjni.so");
    if (dexJni) {
        console.log("[Anti] libdexjni.so @ " + dexJni.base);
        var jniOnLoad = dexJni.findExportByName("JNI_OnLoad");
        if (jniOnLoad) {
            console.log("[Anti] Replacing libdexjni JNI_OnLoad @ " + jniOnLoad);
            Interceptor.replace(jniOnLoad, new NativeCallback(function(vm, reserved) {
                console.log("[Anti] libdexjni JNI_OnLoad replaced");
                return 0x10060000;
            }, 'int', ['pointer', 'pointer']));
        }
        return true;
    }
    return false;
}

if (!replaceDexJniJNI()) {
    var interval2 = setInterval(function() {
        if (replaceDexJniJNI()) clearInterval(interval2);
    }, 50);
    setTimeout(function() { clearInterval(interval2); }, 10000);
}

console.log("[Anti] === v7 hooks installed ===");
