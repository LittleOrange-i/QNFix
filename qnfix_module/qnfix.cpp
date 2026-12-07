// QNFix - Zygisk module to hide root/Zygisk traces from QNongYun (csii.com.qny)
// SAFETY: only PLT hooks (process-local, no libc code patching) and only
// target csii.com.qny. No inline hooks, no mprotect on libc, no global state.
// Filters /proc/self/maps & related reads, scrubs dl_iterate_phdr module
// names, intercepts __system_property_get and ptrace.

#define _GNU_SOURCE
#include <jni.h>
#include <string>
#include <unordered_map>
#include <mutex>
#include <cstring>
#include <cstdarg>
#include <unistd.h>
#include <dlfcn.h>
#include <link.h>
#include <android/log.h>

#include "zygisk.h"

#define LOG_TAG "qnfix"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)

// ---- XOR-encoded forbidden substrings (key 0x5A) ----
static const unsigned char FORBIDDEN_ENC[][24] = {
    {0x20,0x23,0x3d,0x33,0x29,0x31},
    {0x37,0x3b,0x3d,0x33,0x29,0x31},
    {0x29,0x32,0x3b,0x37,0x33,0x31,0x35},
    {0x3c,0x28,0x33,0x3e,0x3b},
    {0x22,0x2a,0x35,0x29,0x3f,0x3e},
    {0x36,0x29,0x2a,0x35,0x29,0x3f,0x3e},
    {0x2c,0x3f,0x39,0x2e,0x35,0x28},
    {0x31,0x3f,0x28,0x34,0x3f,0x36,0x29,0x2f},
    {0x31,0x3f,0x28,0x34,0x3b,0x36,0x29,0x2f},
    {0x75,0x3e,0x3b,0x2e,0x3b,0x75,0x3b,0x3e,0x38,0x75,0x37,0x35,0x3e,0x2f,0x36,0x3f,0x29},
    {0x75,0x3e,0x3b,0x2e,0x3b,0x75,0x3b,0x3e,0x38,0x75},
    {0x75,0x29,0x23,0x29,0x2e,0x3f,0x37,0x75,0x38,0x33,0x34,0x75,0x29,0x2f},
    {0x75,0x29,0x38,0x33,0x34,0x75,0x29,0x2f},
    {0x38,0x2f,0x29,0x23,0x38,0x35,0x22},
    {0x29,0x2f,0x2a,0x3f,0x28,0x2f,0x29,0x3f,0x28},
    {0x37,0x3f,0x35,0x2d,0x39,0x3b},
    {0x2e,0x28,0x33,0x39,0x31,0x23,0x29,0x2e,0x35,0x28,0x3f},
    {0x2e,0x28,0x33,0x39,0x31,0x23,0x05,0x29,0x2e,0x35,0x28,0x3f},
    {0x37,0x33,0x2e,0x37,0x77,0x39,0x3b},
    {0x3b,0x3e,0x31,0x33,0x36,0x36},
    {0x2b,0x34,0x3c,0x33,0x22},
    {0x2b,0x34,0x3c,0x33,0x22},
    {0x36,0x33,0x38,0x20,0x23,0x3d,0x33,0x29,0x31},
    {0x37,0x3b,0x39,0x32,0x33,0x31,0x3b,0x3e,0x35}
};
static const size_t FORBIDDEN_LEN[] = {
    6,6,7,5,6,7,6,8,8,17,10,14,8,7,9,6,11,12,7,6,5,5,9,9
};
static const size_t FORBIDDEN_COUNT = sizeof(FORBIDDEN_LEN)/sizeof(FORBIDDEN_LEN[0]);

static bool contains_forbidden(const char *s) {
    if (!s) return false;
    for (size_t i = 0; i < FORBIDDEN_COUNT; i++) {
        size_t n = FORBIDDEN_LEN[i];
        char pat[24];
        for (size_t j = 0; j < n; j++) pat[j] = (char)(FORBIDDEN_ENC[i][j] ^ 0x5A);
        pat[n] = 0;
        if (strstr(s, pat)) return true;
    }
    return false;
}

// saved originals (RTLD_NEXT addresses; PLT hooks call these, no recursion)
static int (*real_open)(const char *, int, ...) = nullptr;
static int (*real_openat)(int, const char *, int, ...) = nullptr;
static int (*real___open_2)(const char *, int) = nullptr;
static int (*real_access)(const char *, int) = nullptr;
static ssize_t (*real_read)(int, void *, size_t) = nullptr;
static ssize_t (*real_pread64)(int, void *, size_t, off_t) = nullptr;
static int (*real_close)(int) = nullptr;
typedef int (*dl_iterate_cb)(struct dl_phdr_info *, size_t, void *);
typedef int (*dl_iterate_fn)(dl_iterate_cb, void *);
static dl_iterate_fn real_dl_iterate_phdr = nullptr;
static int (*real___system_property_get)(const char *, char *) = nullptr;
static long (*real_ptrace)(int, ...) = nullptr;

struct FdFilter { std::string content; size_t pos = 0; };
static std::unordered_map<int, FdFilter> g_filters;
static std::mutex g_mtx;

static bool is_proc_path(const char *path) {
    if (!path) return false;
    return strstr(path, "/proc/self/maps") || strstr(path, "/proc/self/status") ||
           strstr(path, "/proc/self/mountinfo") || strstr(path, "/proc/self/task") ||
           strstr(path, "/proc/self/cmdline") || strstr(path, "/proc/mounts");
}
static std::string filter_maps(const std::string &in) {
    std::string out; out.reserve(in.size());
    size_t i = 0;
    while (i < in.size()) {
        size_t eol = in.find('\n', i);
        if (eol == std::string::npos) eol = in.size();
        std::string line = in.substr(i, eol - i);
        if (!contains_forbidden(line.c_str())) { out.append(line); if (eol < in.size()) out.push_back('\n'); }
        i = (eol == std::string::npos) ? eol : eol + 1;
    }
    return out;
}
static std::string filter_status(const std::string &in) {
    std::string out = in;
    char *p = strstr(&out[0], "TracerPid:");
    if (p) { char *eol = strchr(p, '\n'); if (eol) memset(p, ' ', (size_t)(eol - p)); }
    return out;
}
static std::string filter_proc(const char *path, const std::string &raw) {
    if (strstr(path, "/proc/self/maps")) return filter_maps(raw);
    if (strstr(path, "/proc/self/status")) return filter_status(raw);
    if (strstr(path, "/proc/self/mountinfo") || strstr(path, "/proc/mounts")) return filter_maps(raw);
    return raw;
}
static void load_filter(int fd, const char *path) {
    char buf[8192]; ssize_t n; std::string raw;
    while ((n = real_read(fd, buf, sizeof buf)) > 0) raw.append(buf, (size_t)n);
    std::lock_guard<std::mutex> lk(g_mtx);
    g_filters[fd] = { filter_proc(path, raw), 0 };
}

static int my_open(const char *path, int flags, ...) {
    mode_t mode = 0; va_list ap; va_start(ap, flags); mode = va_arg(ap, int); va_end(ap);
    int fd = real_open ? real_open(path, flags, mode) : -1;
    if (fd >= 0 && is_proc_path(path)) load_filter(fd, path);
    return fd;
}
static int my_openat(int dirfd, const char *path, int flags, ...) {
    mode_t mode = 0; va_list ap; va_start(ap, flags); mode = va_arg(ap, int); va_end(ap);
    int fd = real_openat ? real_openat(dirfd, path, flags, mode) : -1;
    if (fd >= 0 && is_proc_path(path)) load_filter(fd, path);
    return fd;
}
static int my___open_2(const char *path, int flags) {
    int fd = real___open_2 ? real___open_2(path, flags) : -1;
    if (fd >= 0 && is_proc_path(path)) load_filter(fd, path);
    return fd;
}
static int my_access(const char *path, int mode) {
    return real_access ? real_access(path, mode) : -1;
}
static ssize_t my_read(int fd, void *buf, size_t count) {
    {
        std::lock_guard<std::mutex> lk(g_mtx);
        auto it = g_filters.find(fd);
        if (it != g_filters.end()) {
            FdFilter &f = it->second;
            size_t avail = f.content.size() - f.pos;
            if (avail == 0) return 0;
            size_t copy = count < avail ? count : avail;
            memcpy(buf, f.content.data() + f.pos, copy);
            f.pos += copy;
            return (ssize_t)copy;
        }
    }
    return real_read ? real_read(fd, buf, count) : -1;
}
static ssize_t my_pread64(int fd, void *buf, size_t count, off_t off) {
    std::lock_guard<std::mutex> lk(g_mtx);
    auto it = g_filters.find(fd);
    if (it != g_filters.end()) {
        FdFilter &f = it->second;
        if (off >= (off_t)f.content.size()) return 0;
        size_t avail = f.content.size() - (size_t)off;
        size_t copy = count < avail ? count : avail;
        memcpy(buf, f.content.data() + off, copy);
        return (ssize_t)copy;
    }
    return real_pread64 ? real_pread64(fd, buf, count, off) : -1;
}
static int my_close(int fd) {
    { std::lock_guard<std::mutex> lk(g_mtx); g_filters.erase(fd); }
    return real_close ? real_close(fd) : -1;
}

struct IterCtx { dl_iterate_cb cb; void *data; };
static const char *NEUTRAL = "libc.so";
static int wrap_cb(struct dl_phdr_info *info, size_t size, void *data) {
    IterCtx *ctx = (IterCtx *)data;
    if (info->dlpi_name && contains_forbidden(info->dlpi_name)) info->dlpi_name = NEUTRAL;
    return ctx->cb(info, size, ctx->data);
}
static int my_dl_iterate_phdr(dl_iterate_cb callback, void *data) {
    IterCtx ctx = { callback, data };
    return real_dl_iterate_phdr ? real_dl_iterate_phdr(wrap_cb, &ctx) : -1;
}

static int my___system_property_get(const char *name, char *value) {
    if (name && (strstr(name, "magisk") || strstr(name, "zygisk") ||
                 strstr(name, "lsposed") || strstr(name, "shamiko") ||
                 strstr(name, "kernelsu"))) {
        if (value) value[0] = 0;
        return 0;
    }
    return real___system_property_get ? real___system_property_get(name, value) : 0;
}
static long my_ptrace(int request, ...) { return 0; }

class QNFixModule : public zygisk::ModuleBase {
public:
    zygisk::Api *api = nullptr;
    JNIEnv *env = nullptr;
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        this->api = api; this->env = env;
        real_open = reinterpret_cast<decltype(real_open)>(dlsym(RTLD_NEXT, "open"));
        real_openat = reinterpret_cast<decltype(real_openat)>(dlsym(RTLD_NEXT, "openat"));
        real___open_2 = reinterpret_cast<decltype(real___open_2)>(dlsym(RTLD_NEXT, "__open_2"));
        real_access = reinterpret_cast<decltype(real_access)>(dlsym(RTLD_NEXT, "access"));
        real_read = reinterpret_cast<decltype(real_read)>(dlsym(RTLD_NEXT, "read"));
        real_pread64 = reinterpret_cast<decltype(real_pread64)>(dlsym(RTLD_NEXT, "pread64"));
        real_close = reinterpret_cast<decltype(real_close)>(dlsym(RTLD_NEXT, "close"));
        real_dl_iterate_phdr = (dl_iterate_fn)dlsym(RTLD_NEXT, "dl_iterate_phdr");
        real___system_property_get = reinterpret_cast<decltype(real___system_property_get)>(dlsym(RTLD_NEXT, "__system_property_get"));
        real_ptrace = reinterpret_cast<decltype(real_ptrace)>(dlsym(RTLD_NEXT, "ptrace"));
        LOGI("onLoad");
    }
    void postAppSpecialize(const zygisk::AppSpecializeArgs *args) override {
        const char *pkg = args->nice_name ? env->GetStringUTFChars(args->nice_name, nullptr) : nullptr;
        if (pkg && strstr(pkg, "csii.com.qny")) {
            LOGI("target=%s", pkg);
            // SAFE PLT hooks only (process-local, no libc patching)
            api->pltHookRegister(".*", "open", (void *)my_open, (void **)&real_open);
            api->pltHookRegister(".*", "openat", (void *)my_openat, (void **)&real_openat);
            api->pltHookRegister(".*", "__open_2", (void *)my___open_2, (void **)&real___open_2);
            api->pltHookRegister(".*", "access", (void *)my_access, (void **)&real_access);
            api->pltHookRegister(".*", "read", (void *)my_read, (void **)&real_read);
            api->pltHookRegister(".*", "pread64", (void *)my_pread64, (void **)&real_pread64);
            api->pltHookRegister(".*", "close", (void *)my_close, (void **)&real_close);
            api->pltHookRegister(".*", "dl_iterate_phdr", (void *)my_dl_iterate_phdr, (void **)&real_dl_iterate_phdr);
            api->pltHookRegister(".*", "__system_property_get", (void *)my___system_property_get, (void **)&real___system_property_get);
            api->pltHookRegister(".*", "ptrace", (void *)my_ptrace, (void **)&real_ptrace);
            api->pltHookCommit();
            LOGI("hooks installed");
        }
        if (pkg) env->ReleaseStringUTFChars(args->nice_name, pkg);
    }
};

REGISTER_ZYGISK_MODULE(QNFixModule)
