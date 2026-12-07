#define _GNU_SOURCE
#include <jni.h>
#include <android/log.h>
#include "zygisk.h"
#define LOG_TAG "qnfix"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
class QNFixModule : public zygisk::ModuleBase {
    JNIEnv *env = nullptr;
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override { this->env = env; LOGI("onLoad"); }
    void postAppSpecialize(const zygisk::AppSpecializeArgs *args) override {
        const char *p = args->nice_name ? env->GetStringUTFChars(args->nice_name, nullptr) : nullptr;
        LOGI("postAppSpecialize pkg=%s", p ? p : "(null)");
        if (p) env->ReleaseStringUTFChars(args->nice_name, p);
    }
};
REGISTER_ZYGISK_MODULE(QNFixModule)
