/* sentinel_jvmti.c — Minimal JVMTI agent that publishes a perf-map
 * for inline-cached JVM frames.
 *
 * Build: see Makefile in this directory.
 * Usage: -agentpath:/opt/sentinel/libsentinel_jvmti.so
 *
 * On Agent_OnLoad we enable the CompiledMethodLoad event and open
 * /tmp/perf-<pid>.map.  Every compiled method writes a line:
 *   <code_addr> <code_size> <class>.<method> <SourceFile>
 *
 * The leading `<code_addr> <code_size> <class>.<method>` matches the
 * Linux perf / async-profiler convention so the Rust userspace parser
 * (agent/src/jvm.rs) can reuse the same interval-tree.  We additionally
 * append the declaring class's source-file attribute (from
 * GetSourceFileName) as a trailing token.  This is what lets the Rust
 * resolver attribute Kotlin frames — whose JVM class/method are often
 * synthetic (lambda/`invokeSuspend`/`Intrinsics`) — back to the `.kt`
 * file that declared the call site.  The token is omitted when the class
 * carries no SourceFile attribute, so existing perf consumers that split
 * on the first three fields are unaffected.
 */

#include <jvmti.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static FILE *perf_map = NULL;

static void write_compiled_method(jvmtiEnv *jvmti, jmethodID method,
                                  const void *code_addr, jint code_size)
{
    char *name = NULL;
    char *sig = NULL;
    jclass decl_class = NULL;
    char *class_sig = NULL;
    char *source_file = NULL;

    if ((*jvmti)->GetMethodName(jvmti, method, &name, &sig, NULL) != JVMTI_ERROR_NONE) {
        return;
    }

    if ((*jvmti)->GetMethodDeclaringClass(jvmti, method, &decl_class) == JVMTI_ERROR_NONE) {
        (*jvmti)->GetClassSignature(jvmti, decl_class, &class_sig, NULL);
        /* Source-file attribute (e.g. "PaymentService.kt").  Best-effort:
         * synthetic/array classes have no SourceFile attribute, in which
         * case we simply omit the trailing token. */
        (*jvmti)->GetSourceFileName(jvmti, decl_class, &source_file);
    }

    const char *cls = class_sig ? class_sig : "Unknown";
    size_t cls_len = strlen(cls);
    /* Strip leading 'L' and trailing ';' from JNI class signatures. */
    if (cls_len > 2 && cls[0] == 'L' && cls[cls_len - 1] == ';') {
        cls++;
        cls_len -= 2;
    }

    if (perf_map) {
        fprintf(perf_map, "%lx %x ", (unsigned long)code_addr, (unsigned int)code_size);
        fwrite(cls, 1, cls_len, perf_map);
        if (source_file && source_file[0] != '\0') {
            fprintf(perf_map, ".%s %s\n", name, source_file);
        } else {
            fprintf(perf_map, ".%s\n", name);
        }
        fflush(perf_map);
    }

    if (name) (*jvmti)->Deallocate(jvmti, (unsigned char *)name);
    if (sig) (*jvmti)->Deallocate(jvmti, (unsigned char *)sig);
    if (class_sig) (*jvmti)->Deallocate(jvmti, (unsigned char *)class_sig);
    if (source_file) (*jvmti)->Deallocate(jvmti, (unsigned char *)source_file);
}

void JNICALL cb_compiled_method_load(jvmtiEnv *jvmti, jmethodID method,
                                     jint code_size, const void *code_addr,
                                     jint map_length,
                                     const jvmtiAddrLocationMap *map,
                                     const void *compile_info)
{
    (void)map_length;
    (void)map;
    (void)compile_info;
    write_compiled_method(jvmti, method, code_addr, code_size);
}

JNIEXPORT jint JNICALL Agent_OnLoad(JavaVM *vm, char *options, void *reserved)
{
    (void)options;
    (void)reserved;

    jvmtiEnv *jvmti = NULL;
    jint rc = (*vm)->GetEnv(vm, (void**)&jvmti, JVMTI_VERSION_1_2);
    if (rc != JNI_OK || jvmti == NULL) {
        fprintf(stderr, "sentinel_jvmti: failed to obtain jvmtiEnv (rc=%d)\n", (int)rc);
        return 0;
    }

    jvmtiCapabilities caps;
    jvmtiEventCallbacks callbacks;
    memset(&caps, 0, sizeof(caps));
    memset(&callbacks, 0, sizeof(callbacks));

    caps.can_generate_compiled_method_load_events = 1;
    /* Needed for GetSourceFileName — used to anchor Kotlin attribution. */
    caps.can_get_source_file_name = 1;
    if ((*jvmti)->AddCapabilities(jvmti, &caps) != JVMTI_ERROR_NONE) {
        return 0;
    }

    callbacks.CompiledMethodLoad = cb_compiled_method_load;
    if ((*jvmti)->SetEventCallbacks(jvmti, &callbacks, sizeof(callbacks)) != JVMTI_ERROR_NONE) {
        return 0;
    }

    if ((*jvmti)->SetEventNotificationMode(jvmti, JVMTI_ENABLE,
                                           JVMTI_EVENT_COMPILED_METHOD_LOAD,
                                           NULL) != JVMTI_ERROR_NONE) {
        return 0;
    }

    pid_t pid = getpid();
    char path[256];
    snprintf(path, sizeof(path), "/tmp/perf-%d.map", (int)pid);
    perf_map = fopen(path, "w");
    if (!perf_map) {
        fprintf(stderr, "sentinel_jvmti: failed to open %s\n", path);
        return 0;
    }
    /* Unbuffered — each compiled method is immediately visible to userspace. */
    setbuf(perf_map, NULL);

    fprintf(stderr, "sentinel_jvmti: pid=%d perf-map=%s\n", (int)pid, path);
    return 0;
}

JNIEXPORT void JNICALL Agent_OnUnload(JavaVM *vm)
{
    (void)vm;
    if (perf_map) {
        fclose(perf_map);
        perf_map = NULL;
    }
}
