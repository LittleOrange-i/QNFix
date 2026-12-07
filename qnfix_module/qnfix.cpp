// QNFix - Zygisk module to hide root/Zygisk traces from QNongYun (csii.com.qny)
// Self-unhook inline hooks on libc functions: every caller (including
// libDexHelper.so loaded later) is intercepted; /proc/self/maps reads are
// filtered so the protection lib does not detect Zygisk/Magisk and crash.

#define _GNU_SOURCE
#include <jni.h>
#include <string>
#include <unordered_map>
#include <mutex>
#include <cstring>
#include <cstdarg>
#include <unistd.h>
#include <fcntl.h>
#include <dlfcn.h>
#include <link.h>
#include <sys/mman.h>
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

// ---- target addresses (set to libc function addresses) ----
static void *t_open = nullptr;
static void *t_openat = nullptr;
static void *t___open_2 = nullptr;
static void *t_access = nullptr;
static void *t_read = nullptr;
static void *t_pread64 = nullptr;
static void *t_close = nullptr;
static void *t_dl_iterate_phdr = nullptr;
static void *t___system_property_get = nullptr;
static void *t_ptrace = nullptr;

// saved original 20 bytes per target, for self-unhook
struct Slot { void *target; uint32_t saved[5]; bool installed; };
static Slot g_slots[10];
static std::mutex g_slot_mtx;

static void write_hook_bytes(void *target, void *newFunc) {
    uint32_t *p = (uint32_t *)target;
    p[0] = 0xF94007F0;            // LDR X16, [PC, #8]
    p[1] = 0xD61F0200;            // BR X16
    p[2] = 0xD503201F;            // NOP
    *(uint64_t *)(p + 3) = (uint64_t)(uintptr_t)newFunc;
    __builtin___clear_cache((char *)p, (char *)p + 20);
}
static void install_hook(Slot &s, void *newFunc) {
    uintptr_t page = (uintptr_t)s.target & ~0xFFFULL;
    mprotect((void *)page, 4096, PROT_READ | PROT_WRITE | PROT_EXEC);
    write_hook_bytes(s.target, newFunc);
    s.installed = true;
}
static void uninstall_hook(Slot &s) {
    uintptr_t page = (uintptr_t)s.target & ~0xFFFULL;
    mprotect((void *)page, 4096, PROT_READ | PROT_WRITE | PROT_EXEC);
    memcpy(s.target, s.saved, 20);
    __builtin___clear_cache((char *)s.target, (char *)s.target + 20);
    s.installed = false;
}
static Slot &get_slot(void *target) {
    for (auto &s : g_slots) if (s.target == target) return s;
    return g_slots[0]; // shouldn't happen
}

// RAII: unhook while calling original, rehook after.
struct ScopedUnhook {
    Slot &s; void *nf;
    ScopedUnhook(Slot &s, void *nf) : s(s), nf(nf) { if (s.installed) uninstall_hook(s); }
    ~ScopedUnhook() { if (!s.installed) install_hook(s, nf); }
};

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
static ssize_t my_read(int fd, void *buf, size_t count);  // fwd
static void load_filter(int fd, const char *path) {
    typedef ssize_t (*read_fn)(int, void *, size_t);
    read_fn rd = (read_fn)t_read;
    char buf[8192]; ssize_t n; std::string raw;
    Slot &rs = get_slot(t_read);
    ScopedUnhook su(rs, (void *)my_read);
    while ((n = rd(fd, buf, sizeof buf)) > 0) raw.append(buf, (size_t)n);
    std::lock_guard<std::mutex> lk(g_mtx);
    g_filters[fd] = { filter_proc(path, raw), 0 };
}

static int my_open(const char *path, int flags, ...) {
    mode_t mode = 0; va_list ap; va_start(ap, flags); mode = va_arg(ap, int); va_end(ap);
    Slot &s = get_slot(t_open);
    ScopedUnhook su(s, (void *)my_open);
    typedef int (*fn)(const char *, int, ...);
    int fd = ((fn)t_open)(path, flags, mode);
    if (fd >= 0 && is_proc_path(path)) load_filter(fd, path);
    return fd;
}
static int my_openat(int dirfd, const char *path, int flags, ...) {
    mode_t mode = 0; va_list ap; va_start(ap, flags); mode = va_arg(ap, int); va_end(ap);
    Slot &s = get_slot(t_openat);
    ScopedUnhook su(s, (void *)my_openat);
    typedef int (*fn)(int, const char *, int, ...);
    int fd = ((fn)t_openat)(dirfd, path, flags, mode);
    if (fd >= 0 && is_proc_path(path)) load_filter(fd, path);
    return fd;
}
static int my___open_2(const char *path, int flags) {
    Slot &s = get_slot(t___open_2);
    ScopedUnhook su(s, (void *)my___open_2);
    typedef int (*fn)(const char *, int);
    int fd = ((fn)t___open_2)(path, flags);
    if (fd >= 0 && is_proc_path(path)) load_filter(fd, path);
    return fd;
}
static int my_access(const char *path, int mode) {
    Slot &s = get_slot(t_access);
    ScopedUnhook su(s, (void *)my_access);
    typedef int (*fn)(const char *, int);
    return ((fn)t_access)(path, mode);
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
    Slot &s = get_slot(t_read);
    ScopedUnhook su(s, (void *)my_read);
    typedef ssize_t (*fn)(int, void *, size_t);
    return ((fn)t_read)(fd, buf, count);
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
    Slot &s = get_slot(t_pread64);
    ScopedUnhook su(s, (void *)my_pread64);
    typedef ssize_t (*fn)(int, void *, size_t, off_t);
    return ((fn)t_pread64)(fd, buf, count, off);
}
static int my_close(int fd) {
    { std::lock_guard<std::mutex> lk(g_mtx); g_filters.erase(fd); }
    Slot &s = get_slot(t_close);
    ScopedUnhook su(s, (void *)my_close);
    typedef int (*fn)(int);
    return ((fn)t_close)(fd);
}

typedef int (*dl_iterate_cb)(struct dl_phdr_info *, size_t, void *);
typedef int (*dl_iterate_fn)(dl_iterate_cb, void *);
struct IterCtx { dl_iterate_cb cb; void *data; };
static const char *NEUTRAL = "libc.so";
static int wrap_cb(struct dl_phdr_info *info, size_t size, void *data) {
    IterCtx *ctx = (IterCtx *)data;
    if (info->dlpi_name && contains_forbidden(info->dlpi_name)) info->dlpi_name = NEUTRAL;
    return ctx->cb(info, size, ctx->data);
}
static int my_dl_iterate_phdr(dl_iterate_cb callback, void *data) {
    Slot &s = get_slot(t_dl_iterate_phdr);
    ScopedUnhook su(s, (void *)my_dl_iterate_phdr);
    IterCtx ctx = { callback, data };
    typedef int (*fn)(dl_iterate_cb, void *);
    return ((fn)t_dl_iterate_phdr)(wrap_cb, &ctx);
}

static int my___system_property_get(const char *name, char *value) {
    if (name && (strstr(name, "magisk") || strstr(name, "zygisk") ||
                 strstr(name, "lsposed") || strstr(name, "shamiko") ||
                 strstr(name, "kernelsu"))) {
        if (value) value[0] = 0;
        return 0;
    }
    Slot &s = get_slot(t___system_property_get);
    ScopedUnhook su(s, (void *)my___system_property_get);
    typedef int (*fn)(const char *, char *);
    return ((fn)t___system_property_get)(name, value);
}
static long my_ptrace(int request, ...) {
    return 0;
}

static void hook_one(void *target, void *newFunc) {
    if (!target) { LOGI("null target"); return; }
    Slot &s = get_slot(target);
    if (!s.installed) {
        memcpy(s.saved, target, 20);
        s.target = target;
        install_hook(s, newFunc);
        LOGI("hooked %p -> %p", target, newFunc);
    }
}

class QNFixModule : public zygisk::ModuleBase {
public:
    zygisk::Api *api = nullptr;
    JNIEnv *env = nullptr;
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        this->api = api; this->env = env;
        t_open = dlsym(RTLD_NEXT, "open");
        t_openat = dlsym(RTLD_NEXT, "openat");
        t___open_2 = dlsym(RTLD_NEXT, "__open_2");
        t_access = dlsym(RTLD_NEXT, "access");
        t_read = dlsym(RTLD_NEXT, "read");
        t_pread64 = dlsym(RTLD_NEXT, "pread64");
        t_close = dlsym(RTLD_NEXT, "close");
        t_dl_iterate_phdr = dlsym(RTLD_NEXT, "dl_iterate_phdr");
        t___system_property_get = dlsym(RTLD_NEXT, "__system_property_get");
        t_ptrace = dlsym(RTLD_NEXT, "ptrace");
        LOGI("onLoad");
    }
    void postAppSpecialize(const zygisk::AppSpecializeArgs *args) override {
        const char *pkg = args->nice_name ? env->GetStringUTFChars(args->nice_name, nullptr) : nullptr;
        if (pkg && strstr(pkg, "csii.com.qny")) {
            LOGI("target=%s", pkg);
            hook_one(t_open, (void *)my_open);
            hook_one(t_openat, (void *)my_openat);
            hook_one(t___open_2, (void *)my___open_2);
            hook_one(t_access, (void *)my_access);
            hook_one(t_read, (void *)my_read);
            hook_one(t_pread64, (void *)my_pread64);
            hook_one(t_close, (void *)my_close);
            hook_one(t_dl_iterate_phdr, (void *)my_dl_iterate_phdr);
            hook_one(t___system_property_get, (void *)my___system_property_get);
            hook_one(t_ptrace, (void *)my_ptrace);
        }
        if (pkg) env->ReleaseStringUTFChars(args->nice_name, pkg);
    }
};

REGISTER_ZYGISK_MODULE(QNFixModule)
