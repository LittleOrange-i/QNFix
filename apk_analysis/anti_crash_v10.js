// 黔农云 - Stalker 追踪脚本 v10
// 追踪 JNI_OnLoad 执行流，找到检测代码

console.log("[Anti] === Script v10 loaded ===");

// 不 hook ptrace（避免 SIGTRAP）
// 只追踪执行流

function traceDexHelper() {
    var dexHelper = Process.findModuleByName("libDexHelper.so");
    if (dexHelper) {
        console.log("[Anti] libDexHelper.so @ " + dexHelper.base);
        
        var jniOnLoad = dexHelper.findExportByName("JNI_OnLoad");
        if (jniOnLoad) {
            console.log("[Anti] JNI_OnLoad @ " + jniOnLoad);
            
            // 使用 Stalker 追踪 JNI_OnLoad 的执行
            Stalker.follow(jniOnLoad, {
                events: {
                    compile: function(begin, end) {
                        // console.log("[Stalk] compile: " + begin + " - " + end);
                    },
                    call: function(target, depth) {
                        console.log("[Stalk] call: " + target + " depth=" + depth);
                    },
                    ret: function(target, depth) {
                        // console.log("[Stalk] ret: " + target + " depth=" + depth);
                    },
                    exec: function(begin, end) {
                        // 记录执行的基本块
                        // 只记录关键地址范围
                        if (begin > jniOnLoad && begin < jniOnLoad + 0x10000) {
                            // console.log("[Stalk] exec: " + begin);
                        }
                    }
                },
                onReceive: function(events) {
                    // 处理事件
                }
            });
            
            // 等待一小段时间后停止追踪
            setTimeout(function() {
                Stalker.unfollow();
                console.log("[Anti] Stalker stopped");
            }, 5000);
        }
        return true;
    }
    return false;
}

if (!traceDexHelper()) {
    var interval = setInterval(function() {
        if (traceDexHelper()) clearInterval(interval);
    }, 50);
    setTimeout(function() { clearInterval(interval); }, 10000);
}

// 只 hook 文件操作来记录检测
var libc = Process.findModuleByName("libc.so");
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
    }

    var access = libc.findExportByName("access");
    if (access) {
        Interceptor.attach(access, {
            onEnter: function(args) {
                try {
                    var path = args[0].readCString();
                    if (path) {
                        console.log("[File] access: " + path);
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

console.log("[Anti] === v10 hooks installed ===");
