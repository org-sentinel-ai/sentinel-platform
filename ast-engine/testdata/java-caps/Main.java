// Test fixture: Java package exercising NETWORK_EGRESS + FILE_WRITE +
// PROCESS_SPAWN + CRYPTO_PRIMITIVE + ENV_READ + DYNAMIC_EVAL.
//
// Consumed by the capability classifier tests; not executed.  The only
// "egress" target is a documentation-range host (RFC 5737, TEST-NET-1).
package fixture;

import java.net.http.HttpClient;
import java.security.MessageDigest;
import javax.script.ScriptEngineManager;

public class Main {
    void run() throws Exception {
        HttpClient client = HttpClient.newHttpClient();
        try (FileOutputStream out = new FileOutputStream("/tmp/out")) {
            out.write(0);
        }
        new ProcessBuilder("/bin/true").start();
        MessageDigest.getInstance("SHA-256");
        System.getenv("UPSTREAM");
        new ScriptEngineManager();
    }
}
