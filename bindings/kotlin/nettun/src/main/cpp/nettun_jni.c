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
 * JNI shim between org.nettun.Tunnel and the nettun C ABI. One context per Tunnel
 * object, so several tunnels can coexist. nettun calls back on its own threads; the
 * shim attaches them to the JVM and forwards to the Tunnel's Kotlin methods:
 *
 *   protect(fd: Int): Boolean, onEvent(json: String), onPacket(buf: ByteArray),
 *   dialStream(addr: String): Long, readStream(h, buf): Int, writeStream(h, buf): Int,
 *   closeStream(h), listenPacket(): Long, sendPacketTo(h, buf, addr): Int,
 *   recvPacketFrom(h, buf, addrOut: Array<String?>): Int, closePacket(h),
 *   sendPacket(buf): Int, attachDevice(fd: Int): Int, detachDevice()
 *
 * Native methods return an error string (null on success); Kotlin turns it into an
 * exception.
 */

#include <android/log.h>
#include <jni.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#include "nettun.h"

#define TAG "nettun"
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

static JavaVM *g_vm;
/* Threads stay attached once they call back (nettun's I/O threads do so constantly in
 * the non-blocking dialers shape); the key's destructor detaches them when they exit,
 * which the JVM requires. */
static pthread_key_t g_env_key;

static void detach_at_exit(void *p) {
    (void)p;
    (*g_vm)->DetachCurrentThread(g_vm);
}

typedef struct {
    nettun_tunnel *tunnel;
    jobject self; /* global ref to the org.nettun.Tunnel */
    jmethodID protect, on_event, on_packet;
    jmethodID dial_stream, read_stream, write_stream, close_stream;
    jmethodID listen_packet, send_packet_to, recv_packet_from, close_packet;
    jmethodID send_packet, attach_device, detach_device;
} ctx_t;

static JNIEnv *env_attach(int *attached) {
    JNIEnv *env = NULL;
    *attached = 0;
    if ((*g_vm)->GetEnv(g_vm, (void **)&env, JNI_VERSION_1_6) == JNI_EDETACHED) {
        if ((*g_vm)->AttachCurrentThread(g_vm, &env, NULL) != JNI_OK) return NULL;
        pthread_setspecific(g_env_key, env);
    }
    return env;
}

static void env_detach(int attached) {
    (void)attached; /* see g_env_key */
}

static int clear_exception(JNIEnv *env) {
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionDescribe(env);
        (*env)->ExceptionClear(env);
        return 1;
    }
    return 0;
}

/* ---- callbacks from nettun ---- */

static int32_t cb_protect(void *ud, int64_t fd) {
    ctx_t *c = ud;
    int att;
    JNIEnv *env = env_attach(&att);
    if (!env) return -1;
    jboolean ok = (*env)->CallBooleanMethod(env, c->self, c->protect, (jint)fd);
    int failed = clear_exception(env);
    env_detach(att);
    return (ok && !failed) ? 0 : -1;
}

static void cb_event(void *ud, const char *json) {
    ctx_t *c = ud;
    int att;
    JNIEnv *env = env_attach(&att);
    if (!env) return;
    jstring s = (*env)->NewStringUTF(env, json);
    (*env)->CallVoidMethod(env, c->self, c->on_event, s);
    clear_exception(env);
    (*env)->DeleteLocalRef(env, s);
    env_detach(att);
}

static void cb_packet(void *ud, const uint8_t *buf, size_t len) {
    ctx_t *c = ud;
    int att;
    JNIEnv *env = env_attach(&att);
    if (!env) return;
    jbyteArray arr = (*env)->NewByteArray(env, (jsize)len);
    (*env)->SetByteArrayRegion(env, arr, 0, (jsize)len, (const jbyte *)buf);
    (*env)->CallVoidMethod(env, c->self, c->on_packet, arr);
    clear_exception(env);
    (*env)->DeleteLocalRef(env, arr);
    env_detach(att);
}

static uint64_t cb_open_stream(void *ud, const char *addr) {
    ctx_t *c = ud;
    int att;
    JNIEnv *env = env_attach(&att);
    if (!env) return 0;
    jstring s = (*env)->NewStringUTF(env, addr);
    jlong h = (*env)->CallLongMethod(env, c->self, c->dial_stream, s);
    if (clear_exception(env)) h = 0;
    (*env)->DeleteLocalRef(env, s);
    env_detach(att);
    return (uint64_t)h;
}

/* Shared by read_stream and recv_packet_from: call `mid(h, byte[len], extra...)`.
   `env` is already attached by the caller. */
static intptr_t cb_read_like(JNIEnv *env, ctx_t *c, jmethodID mid, uint64_t h, uint8_t *buf, size_t len,
                             jobjectArray addr_out, char *addr, size_t addr_len) {
    jbyteArray arr = (*env)->NewByteArray(env, (jsize)len);
    jint n = addr_out ? (*env)->CallIntMethod(env, c->self, mid, (jlong)h, arr, addr_out)
                      : (*env)->CallIntMethod(env, c->self, mid, (jlong)h, arr);
    if (clear_exception(env)) n = -1;
    if (n > 0) (*env)->GetByteArrayRegion(env, arr, 0, n, (jbyte *)buf);
    if (n >= 0 && addr_out && addr) {
        jstring s = (jstring)(*env)->GetObjectArrayElement(env, addr_out, 0);
        if (s) {
            const char *cs = (*env)->GetStringUTFChars(env, s, NULL);
            strncpy(addr, cs, addr_len - 1);
            addr[addr_len - 1] = 0;
            (*env)->ReleaseStringUTFChars(env, s, cs);
            (*env)->DeleteLocalRef(env, s);
        } else {
            n = -1;
        }
    }
    (*env)->DeleteLocalRef(env, arr);
    return n;
}

static intptr_t cb_read_stream(void *ud, uint64_t h, uint8_t *buf, size_t len) {
    int att;
    JNIEnv *env = env_attach(&att);
    if (!env) return -1;
    intptr_t n = cb_read_like(env, ud, ((ctx_t *)ud)->read_stream, h, buf, len, NULL, NULL, 0);
    env_detach(att);
    return n;
}

/* Shared by write_stream, send_packet_to and send_packet. */
static intptr_t cb_write_like(ctx_t *c, jmethodID mid, int with_handle, uint64_t h, const uint8_t *buf, size_t len,
                              const char *addr) {
    int att;
    JNIEnv *env = env_attach(&att);
    if (!env) return -1;
    jbyteArray arr = (*env)->NewByteArray(env, (jsize)len);
    (*env)->SetByteArrayRegion(env, arr, 0, (jsize)len, (const jbyte *)buf);
    jint n;
    if (addr) {
        jstring s = (*env)->NewStringUTF(env, addr);
        n = (*env)->CallIntMethod(env, c->self, mid, (jlong)h, arr, s);
        (*env)->DeleteLocalRef(env, s);
    } else if (with_handle) {
        n = (*env)->CallIntMethod(env, c->self, mid, (jlong)h, arr);
    } else {
        n = (*env)->CallIntMethod(env, c->self, mid, arr);
    }
    if (clear_exception(env)) n = -1;
    (*env)->DeleteLocalRef(env, arr);
    env_detach(att);
    return n;
}

static intptr_t cb_write_stream(void *ud, uint64_t h, const uint8_t *buf, size_t len) {
    return cb_write_like(ud, ((ctx_t *)ud)->write_stream, 1, h, buf, len, NULL);
}

static void cb_close_handle(ctx_t *c, jmethodID mid, uint64_t h) {
    int att;
    JNIEnv *env = env_attach(&att);
    if (!env) return;
    (*env)->CallVoidMethod(env, c->self, mid, (jlong)h);
    clear_exception(env);
    env_detach(att);
}

static void cb_close_stream(void *ud, uint64_t h) { cb_close_handle(ud, ((ctx_t *)ud)->close_stream, h); }

static uint64_t cb_open_packet(void *ud) {
    ctx_t *c = ud;
    int att;
    JNIEnv *env = env_attach(&att);
    if (!env) return 0;
    jlong h = (*env)->CallLongMethod(env, c->self, c->listen_packet);
    if (clear_exception(env)) h = 0;
    env_detach(att);
    return (uint64_t)h;
}

static intptr_t cb_send_packet_to(void *ud, uint64_t h, const uint8_t *buf, size_t len, const char *addr) {
    return cb_write_like(ud, ((ctx_t *)ud)->send_packet_to, 1, h, buf, len, addr);
}

static intptr_t cb_recv_packet_from(void *ud, uint64_t h, uint8_t *buf, size_t len, char *addr, size_t addr_len) {
    ctx_t *c = ud;
    int att;
    JNIEnv *env = env_attach(&att);
    if (!env) return -1;
    jclass str_cls = (*env)->FindClass(env, "java/lang/String");
    jobjectArray out = (*env)->NewObjectArray(env, 1, str_cls, NULL);
    intptr_t n = cb_read_like(env, c, c->recv_packet_from, h, buf, len, out, addr, addr_len);
    (*env)->DeleteLocalRef(env, out);
    (*env)->DeleteLocalRef(env, str_cls);
    env_detach(att);
    return n;
}

static void cb_close_packet(void *ud, uint64_t h) { cb_close_handle(ud, ((ctx_t *)ud)->close_packet, h); }

static int32_t cb_send_packet(void *ud, const uint8_t *buf, size_t len) {
    return cb_write_like(ud, ((ctx_t *)ud)->send_packet, 0, 0, buf, len, NULL) < 0 ? 1 : 0;
}

static int32_t cb_attach_device(void *ud, int64_t fd) {
    ctx_t *c = ud;
    int att;
    JNIEnv *env = env_attach(&att);
    if (!env) return 1;
    jint rc = (*env)->CallIntMethod(env, c->self, c->attach_device, (jint)fd);
    if (clear_exception(env)) rc = 1;
    env_detach(att);
    return rc;
}

static void cb_detach_device(void *ud) {
    ctx_t *c = ud;
    int att;
    JNIEnv *env = env_attach(&att);
    if (!env) return;
    (*env)->CallVoidMethod(env, c->self, c->detach_device);
    clear_exception(env);
    env_detach(att);
}

static void cb_release(void *ud) { (void)ud; /* the context is freed by nativeFree */ }

/* ---- helpers ---- */

static jstring take_error(JNIEnv *env, char *err, const char *fallback) {
    jstring s = (*env)->NewStringUTF(env, err ? err : fallback);
    nettun_string_free(err);
    return s;
}

static const char *utf(JNIEnv *env, jstring s) { return s ? (*env)->GetStringUTFChars(env, s, NULL) : NULL; }
static void utf_release(JNIEnv *env, jstring s, const char *c) {
    if (s && c) (*env)->ReleaseStringUTFChars(env, s, c);
}

static jmethodID mid(JNIEnv *env, jclass cls, const char *name, const char *sig) {
    jmethodID m = (*env)->GetMethodID(env, cls, name, sig);
    if (!m) {
        LOGE("missing Tunnel.%s%s", name, sig);
        (*env)->ExceptionClear(env);
    }
    return m;
}

JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    g_vm = vm;
    pthread_key_create(&g_env_key, detach_at_exit);
    return JNI_VERSION_1_6;
}

/* ---- native methods of org.nettun.Tunnel and org.nettun.Nettun ---- */

JNIEXPORT jstring JNICALL Java_org_nettun_Nettun_nativeVersion(JNIEnv *env, jclass cls) {
    (void)cls;
    return (*env)->NewStringUTF(env, nettun_version());
}

JNIEXPORT jboolean JNICALL Java_org_nettun_Nettun_nativeInitLogging(JNIEnv *env, jclass cls, jstring level) {
    (void)cls;
    const char *l = utf(env, level);
    jboolean ok = nettun_init_logging(l) == NETTUN_ERROR_CODE_OK;
    utf_release(env, level, l);
    return ok;
}

/*
 * kind: 0 dialers, 1 packets (callback), 2 device handoff, 3 socks5, 4 packets over fd.
 * Returns the context pointer, or 0 with error_out[0] set.
 */
JNIEXPORT jlong JNICALL Java_org_nettun_Tunnel_nativeNew(JNIEnv *env, jobject self, jstring config_json, jint kind,
                                                        jstring socks_addr, jstring socks_user, jstring socks_pass,
                                                        jlong packet_fd, jobjectArray error_out) {
    ctx_t *c = calloc(1, sizeof *c);
    c->self = (*env)->NewGlobalRef(env, self);
    jclass cls = (*env)->GetObjectClass(env, self);
    c->protect = mid(env, cls, "protect", "(I)Z");
    c->on_event = mid(env, cls, "onEvent", "(Ljava/lang/String;)V");
    c->on_packet = mid(env, cls, "onPacket", "([B)V");
    c->dial_stream = mid(env, cls, "dialStream", "(Ljava/lang/String;)J");
    c->read_stream = mid(env, cls, "readStream", "(J[B)I");
    c->write_stream = mid(env, cls, "writeStream", "(J[B)I");
    c->close_stream = mid(env, cls, "closeStream", "(J)V");
    c->listen_packet = mid(env, cls, "listenPacket", "()J");
    c->send_packet_to = mid(env, cls, "sendPacketTo", "(J[BLjava/lang/String;)I");
    c->recv_packet_from = mid(env, cls, "recvPacketFrom", "(J[B[Ljava/lang/String;)I");
    c->close_packet = mid(env, cls, "closePacket", "(J)V");
    c->send_packet = mid(env, cls, "sendPacket", "([B)I");
    c->attach_device = mid(env, cls, "attachDevice", "(I)I");
    c->detach_device = mid(env, cls, "detachDevice", "()V");

    nettun_transport t;
    memset(&t, 0, sizeof t);
    t.user_data = c;
    t.release = cb_release;
    t.packet_fd = -1;
    char *err = NULL;
    const char *cfg = utf(env, config_json);

    switch (kind) {
    case 0:
        t.kind = NETTUN_TRANSPORT_KIND_DIALERS;
        t.open_stream = cb_open_stream;
        t.read_stream = cb_read_stream;
        t.write_stream = cb_write_stream;
        t.close_stream = cb_close_stream;
        t.open_packet = cb_open_packet;
        t.send_packet_to = cb_send_packet_to;
        t.recv_packet_from = cb_recv_packet_from;
        t.close_packet = cb_close_packet;
        t.nonblocking = true; /* Kotlin bridges the suspend functions; see Bridges.kt */
        break;
    case 1:
        t.kind = NETTUN_TRANSPORT_KIND_PACKETS;
        t.send_packet = cb_send_packet;
        break;
    case 2:
        t.kind = NETTUN_TRANSPORT_KIND_DEVICE_HANDOFF;
        t.attach_device = cb_attach_device;
        t.detach_device = cb_detach_device;
        break;
    case 3: {
        const char *a = utf(env, socks_addr), *u = utf(env, socks_user), *p = utf(env, socks_pass);
        nettun_error_code rc = nettun_transport_socks5(a, u, p, &t, &err);
        utf_release(env, socks_addr, a);
        utf_release(env, socks_user, u);
        utf_release(env, socks_pass, p);
        if (rc != NETTUN_ERROR_CODE_OK) goto fail;
        break;
    }
    case 4:
        t.kind = NETTUN_TRANSPORT_KIND_PACKETS;
        t.packet_fd = packet_fd;
        break;
    default:
        err = NULL;
        goto fail;
    }

    c->tunnel = nettun_new(cfg, &t, cb_event, c, &err);
    if (!c->tunnel) goto fail;
    utf_release(env, config_json, cfg);
    return (jlong)(intptr_t)c;

fail:
    utf_release(env, config_json, cfg);
    (*env)->SetObjectArrayElement(env, error_out, 0, take_error(env, err, "{\"kind\":\"internal\",\"message\":\"nettun_new failed\"}"));
    (*env)->DeleteGlobalRef(env, c->self);
    free(c);
    return 0;
}

#define CTX(h) ((ctx_t *)(intptr_t)(h))

static jstring result(JNIEnv *env, nettun_error_code rc, char *err, const char *what) {
    if (rc == NETTUN_ERROR_CODE_OK) {
        nettun_string_free(err);
        return NULL;
    }
    return take_error(env, err, what);
}

JNIEXPORT jstring JNICALL Java_org_nettun_Tunnel_nativeStart(JNIEnv *env, jobject self, jlong h) {
    (void)self;
    char *err = NULL;
    return result(env, nettun_start(CTX(h)->tunnel, &err), err, "nettun_start");
}

JNIEXPORT jstring JNICALL Java_org_nettun_Tunnel_nativeStartWithFd(JNIEnv *env, jobject self, jlong h, jint fd,
                                                                  jboolean with_protect) {
    (void)self;
    char *err = NULL;
    ctx_t *c = CTX(h);
    return result(env, nettun_start_with_fd(c->tunnel, fd, with_protect ? cb_protect : NULL, c, &err), err,
                  "nettun_start_with_fd");
}

JNIEXPORT jstring JNICALL Java_org_nettun_Tunnel_nativeStartWithPackets(JNIEnv *env, jobject self, jlong h,
                                                                       jboolean with_protect) {
    (void)self;
    char *err = NULL;
    ctx_t *c = CTX(h);
    return result(env, nettun_start_with_packets(c->tunnel, cb_packet, c, with_protect ? cb_protect : NULL, c, &err),
                  err, "nettun_start_with_packets");
}

static jstring inject(JNIEnv *env, jlong h, jbyteArray buf, int transport) {
    jsize len = (*env)->GetArrayLength(env, buf);
    jbyte *b = (*env)->GetByteArrayElements(env, buf, NULL);
    char *err = NULL;
    nettun_error_code rc = transport ? nettun_transport_inject(CTX(h)->tunnel, (const uint8_t *)b, (size_t)len, &err)
                                     : nettun_device_inject(CTX(h)->tunnel, (const uint8_t *)b, (size_t)len, &err);
    (*env)->ReleaseByteArrayElements(env, buf, b, JNI_ABORT);
    return result(env, rc, err, "inject");
}

JNIEXPORT jstring JNICALL Java_org_nettun_Tunnel_nativeInjectPacket(JNIEnv *env, jobject self, jlong h, jbyteArray buf) {
    (void)self;
    return inject(env, h, buf, 0);
}

JNIEXPORT jstring JNICALL Java_org_nettun_Tunnel_nativeTransportInject(JNIEnv *env, jobject self, jlong h, jbyteArray buf) {
    (void)self;
    return inject(env, h, buf, 1);
}

JNIEXPORT jstring JNICALL Java_org_nettun_Tunnel_nativeStop(JNIEnv *env, jobject self, jlong h) {
    (void)self;
    char *err = NULL;
    return result(env, nettun_stop(CTX(h)->tunnel, &err), err, "nettun_stop");
}

JNIEXPORT jstring JNICALL Java_org_nettun_Tunnel_nativeProtectSocket(JNIEnv *env, jobject self, jlong h, jint fd,
                                                                    jstring destination) {
    (void)self;
    char *err = NULL;
    const char *dest = utf(env, destination);
    nettun_error_code rc = nettun_protect_socket(CTX(h)->tunnel, fd, dest, &err);
    utf_release(env, destination, dest);
    return result(env, rc, err, "nettun_protect_socket");
}

JNIEXPORT jstring JNICALL Java_org_nettun_Tunnel_nativeTransportWake(JNIEnv *env, jobject self, jlong h, jlong handle,
                                                                    jint flags) {
    (void)self;
    char *err = NULL;
    return result(env, nettun_transport_wake(CTX(h)->tunnel, (uint64_t)handle, (uint32_t)flags, &err), err,
                  "nettun_transport_wake");
}

JNIEXPORT jstring JNICALL Java_org_nettun_Tunnel_nativeStatus(JNIEnv *env, jobject self, jlong h) {
    (void)self;
    char *s = nettun_status_json(CTX(h)->tunnel);
    jstring r = (*env)->NewStringUTF(env, s ? s : "{\"state\":\"disconnected\"}");
    nettun_string_free(s);
    return r;
}

JNIEXPORT void JNICALL Java_org_nettun_Tunnel_nativeFree(JNIEnv *env, jobject self, jlong h) {
    (void)self;
    ctx_t *c = CTX(h);
    if (!c) return;
    nettun_free(c->tunnel); /* stops if running; callbacks may still fire until this returns */
    (*env)->DeleteGlobalRef(env, c->self);
    free(c);
}
