// 黔农云 - LD_PRELOAD 反闪退库
// 通过 LD_PRELOAD 在 libdexjni.so 之前加载，拦截所有检测函数

#define _GNU_SOURCE
#include <dlfcn.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <signal.h>
#include <android/log.h>

#define LOG_TAG "AntiCrash"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

// 原始函数指针
static int (*real_open)(const char*, int, ...) = NULL;
static int (*real_access)(const char*, int) = NULL;
static FILE* (*real_fopen)(const char*, const char*) = NULL;
static pid_t (*real_ptrace)(enum __ptrace_request, pid_t, void*, void*) = NULL;
static int (*real_execve)(const char*, char* const[], char* const[]) = NULL;

// 拦截的文件路径
static int should_block(const char* path) {
    if (!path) return 0;
    // 检测 root/Xposed 相关文件
    const char* patterns[] = {
        "/system/bin/su", "/system/xbin/su", "/system/app/Superuser",
        "/system/app/Magisk", "/data/adb/magisk", "/sbin/su",
        "/system/lib/libxposed", "/system/lib64/libxposed",
        "/system/framework/XposedBridge", "/data/data/de.robv",
        "/data/data/org.meowca", "/system/bin/busybox",
        "/data/local/bin/su", "/data/local/xbin/su",
        NULL
    };
    for (int i = 0; patterns[i]; i++) {
        if (strstr(path, patterns[i])) return 1;
    }
    return 0;
}

// Hook open
int open(const char* path, int flags, ...) {
    if (!real_open) real_open = dlsym(RTLD_NEXT, "open");
    
    if (should_block(path)) {
        LOGI("Blocked open: %s", path);
        errno = ENOENT;
        return -1;
    }
    return real_open(path, flags);
}

// Hook access
int access(const char* path, int mode) {
    if (!real_access) real_access = dlsym(RTLD_NEXT, "access");
    
    if (should_block(path)) {
        LOGI("Blocked access: %s", path);
        errno = ENOENT;
        return -1;
    }
    return real_access(path, mode);
}

// Hook fopen
FILE* fopen(const char* path, const char* mode) {
    if (!real_fopen) real_fopen = dlsym(RTLD_NEXT, "fopen");
    
    if (should_block(path)) {
        LOGI("Blocked fopen: %s", path);
        errno = ENOENT;
        return NULL;
    }
    return real_fopen(path, mode);
}

// Hook ptrace - 防 anti-debug
pid_t ptrace(enum __ptrace_request request, pid_t pid, void* addr, void* data) {
    if (!real_ptrace) real_ptrace = dlsym(RTLD_NEXT, "ptrace");
    
    LOGI("ptrace intercepted: request=%d, blocking", request);
    return 0;
}

// SIGSEGV handler - 防止崩溃
static void sigsegv_handler(int sig, siginfo_t* info, void* context) {
    LOGI("SIGSEGV caught at addr=%p, resuming execution", info->si_addr);
    // 不让进程崩溃，直接返回
    // 这可能会导致应用行为异常，但至少不会闪退
}

__attribute__((constructor))
static void init(void) {
    LOGI("AntiCrash library loaded via LD_PRELOAD");
    
    // 安装 SIGSEGV handler
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sigsegv_handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    
    LOGI("SIGSEGV handler installed");
}
