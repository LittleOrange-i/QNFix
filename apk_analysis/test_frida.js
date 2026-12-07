console.log("[Anti] Script loaded successfully");
var ptrace = Module.findExportByName("libc.so", "ptrace");
console.log("[Anti] ptrace = " + ptrace);
if (ptrace) {
    Interceptor.attach(ptrace, {
        onEnter: function(args) {
            console.log("[Anti] ptrace called");
        }
    });
    console.log("[Anti] ptrace hooked");
}
console.log("[Anti] Done");
