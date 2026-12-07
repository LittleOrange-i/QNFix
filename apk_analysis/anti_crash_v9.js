// 黔农云 - SIGSEGV 捕获脚本 v9
// 使用 Process.setExceptionHandler 捕获 SIGSEGV

console.log("[Anti] === Script v9 loaded ===");

// 设置异常处理器 - 捕获 SIGSEGV
Process.setExceptionHandler(function(details) {
    console.log("[Anti] Exception caught: " + details.type + " at " + details.address);
    
    if (details.type === 'segv') {
        console.log("[Anti] SIGSEGV at PC=" + details.context.pc);
        console.log("[Anti] LR=" + details.context.lr);
        console.log("[Anti] SP=" + details.context.sp);
        
        // 修改 PC 为 LR（返回地址），跳过崩溃指令
        if (details.context.lr > 0x1000) {
            console.log("[Anti] Setting PC=LR to skip crash");
            details.context.pc = details.context.lr;
            return false; // 继续执行
        } else {
            // LR 也是 0，尝试设置 PC 为 JNI_OnLoad 的地址
            console.log("[Anti] LR is 0, trying to recover...");
            // 不返回 true，让进程继续（可能会再次崩溃）
            return false;
        }
    }
    
    return false; // 继续执行
});

console.log("[Anti] Exception handler installed");

// Hook ptrace
var libc = Process.findModuleByName("libc.so");
if (libc) {
    var ptrace = libc.findExportByName("ptrace");
    if (ptrace) {
        Interceptor.replace(ptrace, new NativeCallback(function() {
            return 0;
        }, 'long', ['int', 'int', 'pointer', 'pointer']));
        console.log("[Anti] ptrace replaced");
    }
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
                    if (path.indexOf("su") !== -1 || path.indexOf("magisk") !== -1 || 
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
                        console.log("[Anti] Blocking openat: " + path);
                        args[1] = Memory.allocUtf8String("/dev/null");
                    }
                }
            } catch(e) {}
        }
    });
    console.log("[Anti] openat hooked");
}

// Hook __open_2
var open2 = libc.findExportByName("__open_2");
if (open2) {
    Interceptor.attach(open2, {
        onEnter: function(args) {
            try {
                var path = args[0].readCString();
                if (path) {
                    console.log("[File] __open_2: " + path);
                    if (path.indexOf("su") !== -1 || path.indexOf("magisk") !== -1 || 
                        path.indexOf("xposed") !== -1) {
                        args[0] = Memory.allocUtf8String("/dev/null");
                    }
                }
            } catch(e) {}
        }
    });
}

// Hook access
var access = libc.findExportByName("access");
if (access) {
    Interceptor.attach(access, {
        onEnter: function(args) {
            try {
                var path = args[0].readCString();
                if (path && (path.indexOf("su") !== -1 || path.indexOf("magisk") !== -1 || 
                    path.indexOf("xposed") !== -1)) {
                    console.log("[Anti] access block: " + path);
                    args[0] = Memory.allocUtf8String("/dev/null");
                }
            } catch(e) {}
        }
    });
}

console.log("[Anti] === v9 hooks installed ===");
