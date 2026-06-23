# Kotlin/JVM attribution fixture (SEN-46)

A minimal Kotlin workload that makes ONE outbound `connect(2)` from a
known package (`com.example.net`) so the agent's JVM resolver can be
verified end-to-end against a real JVM.

The connect is issued from a `suspend fun`, which is the hard case: the
Kotlin compiler rewrites the body into a continuation state machine, so
the live JVM frame is `com.example.net.ApiClient$fetch$1.invokeSuspend`
(plus injected `kotlin.jvm.internal.Intrinsics` null-checks). A naive
resolver misattributes the call to the synthetic class or the `kotlin.*`
helper; the SEN-46 resolver (`agent/src/jvm.rs`) strips the synthetic
`$fetch$1` suffix back to the declared package `com.example.net` and
recovers the `fetch` function name.

The destination is `192.0.2.10` (RFC 5737 TEST-NET-1) — non-routable and
safe to distribute; the connect attempt firing the kprobe is all we
need. Connection failure is expected and caught.

## Layout

```
build.gradle.kts                                 # Gradle (Kotlin DSL) + shadow fat-jar
settings.gradle.kts
src/main/kotlin/com/example/net/ApiClient.kt     # the workload
workload_connect.truth.yaml                       # expected attribution
```

## How CI builds + runs it (SEN-11 kernel/JVM matrix)

The end-to-end run requires a real Linux kernel (eBPF) **and** a real
JVM, so it is gated behind the SEN-11 CI matrix. Locally on macOS the
pure resolution logic is covered by the unit cases in
`agent/tests/jvm_test.rs` and the inline tests in `agent/src/jvm.rs`,
which do **not** need a live JVM.

The CI job must:

1. **Build the JVMTI agent** (`agent/jvmti-agent/`):

   ```bash
   make -C agent/jvmti-agent JAVA_HOME="$JAVA_HOME"
   install -D agent/jvmti-agent/libsentinel_jvmti.so \
     /opt/sentinel/libsentinel_jvmti.so
   ```

2. **Build the fixture fat JAR** (needs the Kotlin/Gradle toolchain):

   ```bash
   ./gradlew -p agent/tests/fixtures/kotlin shadowJar
   # -> agent/tests/fixtures/kotlin/build/libs/app-all.jar
   ```

3. **Launch the agent** (DaemonSet / privileged container on the matrix
   kernel) so its `tcp_connect` probe is live.

4. **Run the workload with the JVMTI agent attached** so it publishes
   `/tmp/perf-<pid>.map` with the source-file token:

   ```bash
   java -agentpath:/opt/sentinel/libsentinel_jvmti.so \
        -jar agent/tests/fixtures/kotlin/build/libs/app-all.jar
   ```

5. **Assert** the emitted event matches `workload_connect.truth.yaml`:
   `package == com.example.net`, `class == com.example.net.ApiClient`,
   `method == fetch`, `synthetic == false`. Crucially it must NOT be
   `kotlin.jvm.internal.Intrinsics` nor the synthetic `$fetch$1` class.

`-Xdebug` is set in `build.gradle.kts` so line-number + `SourceFile`
debug info survives compilation and `GetSourceFileName` resolves
`ApiClient.kt`.
