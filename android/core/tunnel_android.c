#include <jni.h>
#include <pthread.h>
#include <stdlib.h>
#include "_cgo_export.h"

static JavaVM *vm;
static pthread_mutex_t binding_lock = PTHREAD_MUTEX_INITIALIZER;
static jobject vpn;
static jmethodID protect_method;

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *jvm, void *reserved) {
    vm = jvm;
    return JNI_VERSION_1_6;
}

// Called from Go dialer threads for both TCP and UDP. A local reference stays
// valid when shutdown concurrently releases the service's global reference.
int eivroProtect(int fd) {
    JNIEnv *env = NULL;
    int attached = 0;
    jint state = (*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6);
    if (state == JNI_EDETACHED) {
        if ((*vm)->AttachCurrentThread(vm, &env, NULL) != JNI_OK) return 0;
        attached = 1;
    } else if (state != JNI_OK) {
        return 0;
    }
    pthread_mutex_lock(&binding_lock);
    jobject current = vpn ? (*env)->NewLocalRef(env, vpn) : NULL;
    jmethodID method = protect_method;
    pthread_mutex_unlock(&binding_lock);
    jboolean success = JNI_FALSE;
    if (current) {
        success = (*env)->CallBooleanMethod(env, current, method, fd);
        (*env)->DeleteLocalRef(env, current);
    }
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        success = JNI_FALSE;
    }
    if (attached) (*vm)->DetachCurrentThread(vm);
    return success == JNI_TRUE;
}

static void release_vpn(JNIEnv *env) {
    pthread_mutex_lock(&binding_lock);
    if (vpn) (*env)->DeleteGlobalRef(env, vpn);
    vpn = NULL;
    pthread_mutex_unlock(&binding_lock);
}

static jint run(JNIEnv *env, jbyteArray bytes, jint fd) {
    jsize size = (*env)->GetArrayLength(env, bytes);
    if (size <= 0 || size > 1024*1024) return 1;
    jbyte *data = (*env)->GetByteArrayElements(env, bytes, NULL);
    if (!data) return 1;
    int result = eivroRun((char *)data, size, fd);
    (*env)->ReleaseByteArrayElements(env, bytes, data, JNI_ABORT);
    return result;
}

JNIEXPORT jint JNICALL Java_io_eivro_client_NativeTunnel_start(
        JNIEnv *env, jobject self, jobject service, jbyteArray bytes, jint fd) {
    if (fd < 0) return 1;
    jclass type = (*env)->GetObjectClass(env, service);
    jmethodID method = (*env)->GetMethodID(env, type, "protect", "(I)Z");
    if (!method) return 1;
    pthread_mutex_lock(&binding_lock);
    if (vpn) {
        pthread_mutex_unlock(&binding_lock);
        return 1;
    }
    vpn = (*env)->NewGlobalRef(env, service);
    protect_method = method;
    int bound = vpn != NULL;
    pthread_mutex_unlock(&binding_lock);
    if (!bound) return 1;
    jint result = run(env, bytes, fd);
    if (result != 0) release_vpn(env);
    return result;
}

JNIEXPORT jint JNICALL Java_io_eivro_client_NativeTunnel_check(
        JNIEnv *env, jobject self, jbyteArray bytes) {
    return run(env, bytes, -1);
}

JNIEXPORT void JNICALL Java_io_eivro_client_NativeTunnel_stop(JNIEnv *env, jobject self) {
    eivroStop();
    release_vpn(env);
}

JNIEXPORT void JNICALL Java_io_eivro_client_NativeTunnel_cancel(JNIEnv *env, jobject self) {
    eivroCancel();
}

JNIEXPORT jint JNICALL Java_io_eivro_client_NativeTunnel_probe(JNIEnv *env, jobject self) {
    return eivroProbe();
}
