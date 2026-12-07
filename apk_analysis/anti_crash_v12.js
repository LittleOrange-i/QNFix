// 黔农云 - 日志监控脚本 v12
// Hook __android_log_print 和 write 来捕获 DexProtector 的日志

console.log("[Anti] === Script v12 loaded ===");

var libc = Process.findModuleByName("libc.so");
if (!libc) {
    console.log("[Anti] FATAL: libc not found");
} else {
    // Hook __android_log_print
    var logPrint = libc.findExportByName("__android_log_print");
    if (logPrint) {
        Interceptor.attach(logPrint, {
            onEnter: function(args) {
                try {
                    var prio = args[0].toInt32();
                    var tag = args[1].readCString();
                    var msg = args[2].readCString();
                    if (msg) {
                        console.log("[Log][" + tag + "] " + msg);
                    }
                } catch(e) {}
            }
        });
        console.log("[Anti] __android_log_print hooked");
    }

    // Hook write - 捕获所有输出
    var write = libc.findExportByName("write");
    if (write) {
        Interceptor.attach(write, {
            onEnter: function(args) {
                var fd = args[0].toInt32();
                if (fd === 1 || fd === 2) {
                    try {
                        var buf = args[1];
                        var count = args[2].toInt32();
                        var str = buf.readUtf8String(count);
                        if (str) {
                            console.log("[Write" + fd + "] " + str);
                        }
                    } catch(e) {}
                }
            }
        });
        console.log("[Anti] write hooked");
    }

    // Hook ptrace
    var ptrace = libc.findExportByName("ptrace");
    if (ptrace) {
        Interceptor.attach(ptrace, {
            onEnter: function(args) {
                console.log("[Anti] ptrace req=" + args[0].toInt32());
            },
            onLeave: function(retval) {
                retval.replace(0);
            }
        });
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
    }
}

console.log("[Anti] === v12 hooks installed ===");
