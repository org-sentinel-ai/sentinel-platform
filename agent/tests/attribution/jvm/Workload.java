// Synthetic JVM attribution workload: outbound TCP connect (SEN-45).
//
// This workload makes ONE known syscall — a connect(2) (agent
// `tcp_connect` event) — from inside the OkHttp client library.  The
// agent reads the JVM perf-map written by our bundled JVMTI agent (or
// async-profiler), looks the captured instruction pointer up in the
// interval tree, and `jvm::parse_jvm_symbol()` splits the
// `okhttp3/internal/connection/RealConnection.connectSocket` symbol into
// class/method/package, attributing the syscall to the `okhttp3.*`
// package.  `file_name` is the mapped `.jar` path the resolver reports
// via its /proc/<pid>/maps fallback.
//
// NOTE: the Kotlin fixture (SEN-46) exercises the SAME resolver from
// Kotlin bytecode; this Java workload and that Kotlin one share the
// jvm/ ground-truth schema.  Destination is RFC 5737 TEST-NET-1.
//
// Built + run by the CI launcher with the JVMTI symbol agent attached:
//   javac -cp okhttp.jar Workload.java
//   java -agentpath:libjvmti_symbols.so -cp okhttp.jar:. Workload
import okhttp3.OkHttpClient;
import okhttp3.Request;
import java.util.concurrent.TimeUnit;

public class Workload {
    public static void main(String[] args) {
        OkHttpClient client = new OkHttpClient.Builder()
            .connectTimeout(1, TimeUnit.MILLISECONDS)
            .build();
        Request request = new Request.Builder()
            .url("http://192.0.2.10/")
            .build();
        try {
            // execute() issues connect() from inside okhttp3's
            // RealConnection.connectSocket().
            client.newCall(request).execute().close();
        } catch (Exception e) {
            // Unreachable TEST-NET endpoint; the connect() syscall has
            // already fired and been attributed to okhttp3.
        }
    }
}
