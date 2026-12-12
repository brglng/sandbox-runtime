#include <errno.h>
#include <poll.h>
#include <stdarg.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <linux/seccomp.h>

int __real_ioctl(int fd, unsigned long request, void *arg);

/* Linked only into the CI test helpers, never the package. */
int __wrap_ioctl(int fd, unsigned long request, ...) {
    va_list args;
    va_start(args, request);
    void *arg = va_arg(args, void *);
    va_end(args);
    if (request == SECCOMP_IOCTL_NOTIF_SEND) {
#if defined(SRT_TEST_REJECT)
        static const char marker[] = "test: rejected observer probe reply\n";
#elif defined(SRT_TEST_DEADLINE)
        /* Longer than the test watchdog; only the startup deadline should
         * interrupt this simulated stuck reply. */
        static const char waiting[] = "test: waiting for observer probe deadline\n";
        (void)!write(STDERR_FILENO, waiting, sizeof(waiting) - 1);
        if (poll(NULL, 0, 30000) != -1 || errno != EINTR) {
            errno = EIO;
            return -1;
        }
        static const char marker[] = "test: observer probe reply interrupted\n";
#elif defined(SRT_TEST_COMMITTED)
        /* Allow the actual probe reply; fail the first workload notification. */
        static int probe_replied;
        if (!probe_replied) {
            int result = __real_ioctl(fd, request, arg);
            if (result == 0) probe_replied = 1;
            return result;
        }
        static const char marker[] = "test: rejected committed observer reply\n";
#else
#error "select a test-only observer fault"
#endif
        (void)!write(STDERR_FILENO, marker, sizeof(marker) - 1);
        errno = EPERM;
        return -1;
    }
    return __real_ioctl(fd, request, arg);
}
