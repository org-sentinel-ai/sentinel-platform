// Synthetic Kotlin attribution workload: outbound TCP connect from a
// known package (SEN-46).
//
// This workload makes ONE known syscall — a connect(2) (agent
// `tcp_connect` event) — from inside the `com.example.net` package.
// The connect is issued from a `suspend fun`, so the Kotlin compiler
// rewrites the body into a continuation state machine: the frame the
// agent observes is `invokeSuspend` on the synthetic class
// `com.example.net.ApiClient$fetch$1`.  A naive resolver would blame
// the synthetic class (or the `kotlin.jvm.internal.Intrinsics` null
// check the compiler injects); the SEN-46 resolver strips the synthetic
// suffix back to the DECLARED package `com.example.net`.
//
// MUST be run with the bundled JVMTI agent so it writes
// /tmp/perf-<pid>.map (see README for the -agentpath flag); the CI
// launcher does this.
//
// Destination is RFC 5737 TEST-NET-1 so the workload is safe and
// hermetic; the connect attempt firing the kprobe is all we need.

package com.example.net

import java.net.InetSocketAddress
import java.net.Socket
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext

class ApiClient {
    // `suspend fun` → compiled to a continuation state machine.  The
    // outbound connect() lives in the resumable `invokeSuspend` body.
    suspend fun fetch(host: String, port: Int) {
        withContext(Dispatchers.IO) {
            Socket().use { socket ->
                // Connection failure is expected; the connect() syscall has
                // already been emitted and attributed to com.example.net.
                runCatching {
                    socket.connect(InetSocketAddress(host, port), 1_000)
                }
            }
        }
    }
}

fun main() = runBlocking {
    // 192.0.2.10 is RFC 5737 TEST-NET-1 — safe, non-routable.
    ApiClient().fetch("192.0.2.10", 80)
}
