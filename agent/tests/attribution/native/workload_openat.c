/*
 * Synthetic native (compiled C) attribution workload: file write
 * (openat-for-write) (SEN-45).
 *
 * This workload makes ONE known syscall — an openat(2) with O_WRONLY
 * (agent FILE_WRITE path) — directly from compiled native code.  The
 * agent frame-pointer-unwinds, resolves the IP to `main` via ELF symbol
 * lookup, and attributes the syscall by GNU build-id (see
 * workload_connect.truth.yaml for why build-id is the native identity).
 *
 * Writes to a fixed temp path and unlinks it, so the workload is
 * hermetic.  Built with the SAME pinned build-id as workload_connect.c
 * is NOT desired — each binary gets its own pinned id so attribution is
 * unambiguous per workload.
 *
 *   cc -fno-omit-frame-pointer -no-pie \
 *      -Wl,--build-id=0x0badc0de0badc0de0badc0de0badc0de0badc0de \
 *      -o workload_openat workload_openat.c
 */
#include <fcntl.h>
#include <unistd.h>

int main(void) {
    const char *path = "/tmp/attrbench-native-openat.tmp";
    /* openat() for write issued directly from main(). */
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) {
        (void)write(fd, "sentinel", 8);
        close(fd);
        unlink(path);
    }
    /* Linger so the agent's async stack resolver can still read
     * /proc/<pid>/maps + the on-disk ELF (benchmark observability). */
    sleep(2);
    return 0;
}
