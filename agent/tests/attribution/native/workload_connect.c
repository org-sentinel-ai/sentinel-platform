/*
 * Synthetic native (compiled C) attribution workload: outbound TCP
 * connect (SEN-45).
 *
 * This workload makes ONE known syscall — a connect(2) (agent
 * `tcp_connect` event) — directly from compiled native code.  The agent
 * frame-pointer-unwinds the stack, resolves the captured IP to a symbol
 * via `goblin` ELF symbol-table lookup, and reports:
 *
 *   package_name -> frame.build_id     (the GNU build-id of the ELF; for
 *                                        a native binary with no language
 *                                        package manager this is the
 *                                        stable identity signal)
 *   function_name-> resolved symbol     ("main" here)
 *   file_name    -> frame.binary_path   (the on-disk ELF path)
 *
 * Destination is RFC 5737 TEST-NET-1; the connect fails fast but the
 * syscall has already fired and been attributed.
 *
 * Built reproducibly by the CI launcher with a PINNED build-id so the
 * ground truth is deterministic:
 *   cc -fno-omit-frame-pointer -no-pie \
 *      -Wl,--build-id=0xdeadbeefcafef00ddeadbeefcafef00ddeadbeef \
 *      -o workload_connect workload_connect.c
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return 1;
    }
    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(80);
    inet_pton(AF_INET, "192.0.2.10", &addr.sin_addr);
    /* connect() issued directly from main(); attributed to this ELF. */
    (void)connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    close(fd);
    /* Linger so the agent's async stack resolver can still read
     * /proc/<pid>/maps + the on-disk ELF. A real service is long-lived;
     * the instant exit is a benchmark artifact, not the syscall under test. */
    sleep(2);
    return 0;
}
