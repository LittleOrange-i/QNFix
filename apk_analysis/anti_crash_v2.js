// 黔农云 - 精准反闪退脚本
var hooked = false;

function hookAll() {
    if (hooked) return;
    hooked = true;

    // 1. Hook ptrace - 防 anti-debug
    var ptrace = Module.findExportByName("libc.so", "ptrace");
    if (ptrace) {
        Interceptor.replace(ptrace, new NativeCallback(function(req, pid, addr, data) {
            console.log("[Anti] ptrace blocked, req=" + req);
            return 0;
        }, 'long', ['int', 'int', 'pointer', 'pointer']));
        console.log("[Anti] ptrace hooked");
    }

    // 2. Hook open
    var open = Module.findExportByName("libc.so", "open");
    if (open) {
        Interceptor.attach(open, {
            onEnter: function(args) {
                try {
                    var path = args[0].readCString();
                    if (path && (path.indexOf("su") !== -1 || path.indexOf("xposed") !== -1 ||
                        path.indexOf("magisk") !== -1 || path.indexOf("busybox") !== -1)) {
                        console.log("[Anti] open blocked: " + path);
                        args[0] = Memory.allocUtf8String("/dev/null");
                    }
                } catch(e) {}
            }
        });
    }

    // 3. Hook access
    var access = Module.findExportByName("libc.so", "access");
    if (access) {
        Interceptor.attach(access, {
            onEnter: function(args) {
                try {
                    var path = args[0].readCString();
                    if (path && (path.indexOf("su") !== -1 || path.indexOf("xposed") !== -1 ||
                        path.indexOf("magisk") !== -1)) {
                        console.log("[Anti] access blocked: " + path);
                        args[0] = Memory.allocUtf8String("/dev/null");
                    }
                } catch(e) {}
            }
        });
    }

    // 4. Hook popen
    var popen = Module.findExportByName("libc.so", "popen");
    if (popen) {
        Interceptor.attach(popen, {
            onEnter: function(args) {
                try {
                    var cmd = args[0].readCString();
                    if (cmd && (cmd.indexOf("su") !== -1 || cmd.indexOf("which") !== -1 ||
                        cmd.indexOf("mount") !== -1)) {
                        console.log("[Anti] popen blocked: " + cmd);
                        args[0] = Memory.allocUtf8String("true");
                    }
                } catch(e) {}
            }
        });
    }

    // 5. Hook system
    var system = Module.findExportByName("libc.so", "system");
    if (system) {
        Interceptor.attach(system, {
            onEnter: function(args) {
                try {
                    var cmd = args[0].readCString();
                    if (cmd && (cmd.indexOf("su") !== -1 || cmd.indexOf("which") !== -1)) {
                        console.log("[Anti] system blocked: " + cmd);
                        args[0] = Memory.allocUtf8String("true");
                    }
                } catch(e) {}
            }
        });
    }

    console.log("[Anti] All hooks installed!");
}

hookAll();

// 监控 DexProtector 库加载
var checkInterval = setInterval(function() {
    var dexHelper = Process.findModuleByName("libDexHelper.so");
    if (dexHelper) {
        console.log("[Anti] libDexHelper.so loaded: " + dexHelper.base);
        dexHelper.enumerateExports().forEach(function(exp) {
            console.log("[Anti] Export: " + exp.name + " @ " + exp.address);
        });
        clearInterval(checkInterval);
    }
}, 100);

setTimeout(function() { clearInterval(checkInterval); }, 15000);
