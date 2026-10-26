/*
 * Copyright 2026 The Outline Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * JNI shim between the sample VpnService and the nettun C ABI. The protect
 * callback calls back into Kotlin so VpnService.protect() keeps the transport's
 * sockets out of the tunnel; events are forwarded as JSON strings.
 */

#include <android/log.h>
#include <jni.h>
#include <stdlib.h>
#include <string.h>

#include "nettun.h"

#define TAG "nettun"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

static JavaVM *g_vm;
static jobject g_service;        /* global ref to the VpnService instance */
static jmethodID g_protect;      /* boolean protect(int fd) */
static jmethodID g_on_event;     /* void onNettunEvent(String json) */
static nettun_tunnel *g_tunnel;

static JNIEnv *env_for_this_thread(int *attached) {
    JNIEnv *env = NULL;
    *attached = 0;
    if ((*g_vm)->GetEnv(g_vm, (void **)&env, JNI_VERSION_1_6) == JNI_EDETACHED) {
        if ((*g_vm)->AttachCurrentThread(g_vm, &env, NULL) != JNI_OK) return NULL;
        *attached = 1;
    }
    return env;
}

static int32_t protect_cb(void *ud, int64_t fd) {
    (void)ud;
    int attached;
    JNIEnv *env = env_for_this_thread(&attached);
    if (!env) return -1;
    jboolean ok = (*env)->CallBooleanMethod(env, g_service, g_protect, (jint)fd);
    if (attached) (*g_vm)->DetachCurrentThread(g_vm);
    return ok ? 0 : -1;
}

static void event_cb(void *ud, const char *json) {
    (void)ud;
    int attached;
    JNIEnv *env = env_for_this_thread(&attached);
    if (!env) return;
    jstring s = (*env)->NewStringUTF(env, json);
    (*env)->CallVoidMethod(env, g_service, g_on_event, s);
    (*env)->DeleteLocalRef(env, s);
    if (attached) (*g_vm)->DetachCurrentThread(g_vm);
}

JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    g_vm = vm;
    nettun_init_logging("debug");
    LOGI("nettun %s loaded", nettun_version());
    return JNI_VERSION_1_6;
}

/* Returns NULL on success, or an error string. Takes ownership of `fd`. */
JNIEXPORT jstring JNICALL
Java_org_nettun_sample_NettunVpnService_nativeStart(JNIEnv *env, jobject service, jint fd,
                                                    jstring socks_addr, jstring config_json) {
    if (g_tunnel) return (*env)->NewStringUTF(env, "already started");
    g_service = (*env)->NewGlobalRef(env, service);
    jclass cls = (*env)->GetObjectClass(env, service);
    g_protect = (*env)->GetMethodID(env, cls, "protect", "(I)Z");
    g_on_event = (*env)->GetMethodID(env, cls, "onNettunEvent", "(Ljava/lang/String;)V");

    const char *addr = (*env)->GetStringUTFChars(env, socks_addr, NULL);
    const char *cfg = (*env)->GetStringUTFChars(env, config_json, NULL);
    char *err = NULL;
    nettun_transport t;
    memset(&t, 0, sizeof t);
    jstring result = NULL;

    if (nettun_transport_socks5(addr, NULL, NULL, &t, &err) != NETTUN_ERROR_CODE_OK) {
        result = (*env)->NewStringUTF(env, err ? err : "socks5 transport");
        goto out;
    }
    g_tunnel = nettun_new(cfg, &t, event_cb, NULL, &err);
    if (!g_tunnel) {
        result = (*env)->NewStringUTF(env, err ? err : "nettun_new");
        goto out;
    }
    if (nettun_start_with_fd(g_tunnel, fd, protect_cb, NULL, &err) != NETTUN_ERROR_CODE_OK) {
        result = (*env)->NewStringUTF(env, err ? err : "nettun_start_with_fd");
        nettun_free(g_tunnel);
        g_tunnel = NULL;
        goto out;
    }
    LOGI("tunnel started on fd %d", fd);
out:
    nettun_string_free(err);
    (*env)->ReleaseStringUTFChars(env, socks_addr, addr);
    (*env)->ReleaseStringUTFChars(env, config_json, cfg);
    return result;
}

JNIEXPORT void JNICALL
Java_org_nettun_sample_NettunVpnService_nativeStop(JNIEnv *env, jobject service) {
    (void)service;
    if (!g_tunnel) return;
    nettun_stop(g_tunnel, NULL);
    nettun_free(g_tunnel);
    g_tunnel = NULL;
    if (g_service) {
        (*env)->DeleteGlobalRef(env, g_service);
        g_service = NULL;
    }
    LOGI("tunnel stopped");
}

JNIEXPORT jstring JNICALL
Java_org_nettun_sample_NettunVpnService_nativeStatus(JNIEnv *env, jobject service) {
    (void)service;
    if (!g_tunnel) return (*env)->NewStringUTF(env, "{\"state\":\"disconnected\"}");
    char *s = nettun_status_json(g_tunnel);
    jstring r = (*env)->NewStringUTF(env, s ? s : "{}");
    nettun_string_free(s);
    return r;
}
