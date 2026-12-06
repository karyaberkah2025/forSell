/*
 * FRONTIER native clone3 launcher.
 *
 * The post-clone child path is C-only and uses syscalls/libc interfaces before
 * execveat; it never returns to CPython. The parent sends the enrolled pidfd
 * to the TCB over an already-connected Unix SOCK_SEQPACKET socket.
 *
 * Build with: python -m ci.build_clone3_launcher
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <linux/sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <signal.h>

extern char **environ;
#include <limits.h>

#ifndef CLONE_INTO_CGROUP
#define CLONE_INTO_CGROUP 0x200000000ULL
#endif
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#ifndef SYS_clone3
#define SYS_clone3 435
#endif
#ifndef SYS_close_range
#define SYS_close_range 436
#endif
#ifndef SYS_pidfd_send_signal
#define SYS_pidfd_send_signal 424
#endif

struct clone_args_v0 {
    uint64_t flags;
    uint64_t pidfd;
    uint64_t child_tid;
    uint64_t parent_tid;
    uint64_t exit_signal;
    uint64_t stack;
    uint64_t stack_size;
    uint64_t tls;
    uint64_t set_tid;
    uint64_t set_tid_size;
    uint64_t cgroup;
};

_Static_assert(sizeof(struct clone_args_v0) == 88, "clone_args ABI must be 88 bytes");

static int parse_fd(const char *s) {
    char *end = NULL;
    long value = strtol(s, &end, 10);
    if (!s[0] || !end || *end || value < 0 || value > INT_MAX) return -1;
    return (int)value;
}

static int parse_uid(const char *s, uid_t *out) {
    char *end = NULL;
    unsigned long value = strtoul(s, &end, 10);
    if (!s[0] || !end || *end || value > UINT_MAX) return -1;
    *out = (uid_t)value;
    return 0;
}

static int parse_gid(const char *s, gid_t *out) {
    char *end = NULL;
    unsigned long value = strtoul(s, &end, 10);
    if (!s[0] || !end || *end || value > UINT_MAX) return -1;
    *out = (gid_t)value;
    return 0;
}

static void child_fail(int error_fd, int error_code) {
    if (error_fd >= 0) {
        ssize_t written = write(error_fd, &error_code, sizeof(error_code));
        if (written != (ssize_t)sizeof(error_code)) _exit(127);
    }
    _exit(126);
}

/*
 * The launcher must inherit an already-confined service identity. It must not
 * attempt a privilege transition after clone3, and it must never carry host
 * supplementary groups into the execution boundary.
 */
static int validate_no_capability_authority(void) {
    struct __user_cap_header_struct header = {
        .version = _LINUX_CAPABILITY_VERSION_3,
        .pid = 0
    };
    struct __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3];
    memset(data, 0, sizeof(data));

    if (syscall(SYS_capget, &header, data) < 0) return errno;
    for (size_t i = 0; i < _LINUX_CAPABILITY_U32S_3; i++) {
        if (data[i].effective != 0 ||
            data[i].permitted != 0 ||
            data[i].inheritable != 0) return EPERM;
    }

    int no_new_privileges = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
    if (no_new_privileges < 0) return errno;
    if (no_new_privileges != 1) return EPERM;

    for (int capability = 0; capability <= CAP_LAST_CAP; capability++) {
        int bounding = prctl(PR_CAPBSET_READ, capability, 0, 0, 0);
        if (bounding < 0) return errno;
        if (bounding != 0) return EPERM;

        int ambient = prctl(
            PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, capability, 0, 0
        );
        if (ambient < 0) return errno;
        if (ambient != 0) return EPERM;
    }
    return 0;
}

static int validate_runtime_identity(uid_t target_uid, gid_t target_gid) {
    uid_t real_uid, effective_uid, saved_uid;
    gid_t real_gid, effective_gid, saved_gid;

    if (getresuid(&real_uid, &effective_uid, &saved_uid) < 0) return errno;
    if (getresgid(&real_gid, &effective_gid, &saved_gid) < 0) return errno;

    if (real_uid == 0 || real_uid != effective_uid || real_uid != saved_uid ||
        real_uid != target_uid) return EPERM;
    if (real_gid == 0 || real_gid != effective_gid || real_gid != saved_gid ||
        real_gid != target_gid) return EPERM;

    int supplementary_count = getgroups(0, NULL);
    if (supplementary_count < 0) return errno;
    if (supplementary_count != 0) return EPERM;

    int capability_error = validate_no_capability_authority();
    if (capability_error != 0) return capability_error;
    return 0;
}

/* Validate every descriptor role before clone3 can create a process. */
static int validate_fd_roles(
    int cgroup_fd, int exec_fd, int notify_fd, int error_fd,
    const int *keep, size_t keep_count
) {
    struct stat st;
    int flags;

    if (cgroup_fd < 4 || exec_fd < 4 || notify_fd < 4 || error_fd < 4)
        return EINVAL;

    if (fstat(cgroup_fd, &st) < 0 || !S_ISDIR(st.st_mode)) return EBADF;
    flags = fcntl(cgroup_fd, F_GETFL);
    if (flags < 0 || (flags & O_ACCMODE) != O_RDONLY) return EBADF;

    if (fstat(exec_fd, &st) < 0 || !S_ISREG(st.st_mode)) return EBADF;
    flags = fcntl(exec_fd, F_GETFL);
    if (flags < 0 || (flags & O_ACCMODE) != O_RDONLY) return EBADF;

    int socket_type = 0;
    socklen_t socket_type_len = sizeof(socket_type);
    if (getsockopt(notify_fd, SOL_SOCKET, SO_TYPE,
                   &socket_type, &socket_type_len) < 0 ||
        socket_type != SOCK_SEQPACKET) return ENOTSOCK;
#ifdef SO_DOMAIN
    int socket_domain = 0;
    socklen_t socket_domain_len = sizeof(socket_domain);
    if (getsockopt(notify_fd, SOL_SOCKET, SO_DOMAIN,
                   &socket_domain, &socket_domain_len) < 0 ||
        socket_domain != AF_UNIX) return EAFNOSUPPORT;
#endif
    struct sockaddr_storage peer_address;
    socklen_t peer_address_len = sizeof(peer_address);
    if (getpeername(notify_fd, (struct sockaddr *)&peer_address,
                    &peer_address_len) < 0) return ENOTCONN;

    if (fstat(error_fd, &st) < 0 || !S_ISFIFO(st.st_mode)) return EBADF;
    flags = fcntl(error_fd, F_GETFL);
    if (flags < 0 || (flags & O_ACCMODE) != O_WRONLY) return EBADF;
    for (size_t i = 0; i < keep_count; i++) {
        if (keep[i] < 4 || fcntl(keep[i], F_GETFD) < 0) return EBADF;
    }
    return 0;
}

static void close_unlisted(const int *keep, size_t keep_count) {
    /* close_range is used in intervals so the allowlist remains open. */
    int sorted[130];
    if (keep_count > 130) _exit(126);
    for (size_t i = 0; i < keep_count; i++) sorted[i] = keep[i];
    for (size_t i = 0; i < keep_count; i++) {
        for (size_t j = i + 1; j < keep_count; j++) {
            if (sorted[j] < sorted[i]) {
                int tmp = sorted[i]; sorted[i] = sorted[j]; sorted[j] = tmp;
            }
        }
    }
    unsigned int start = 3;
    for (size_t i = 0; i < keep_count; i++) {
        if (sorted[i] < 3) continue;
        if ((unsigned int)sorted[i] > start) {
            if (syscall(SYS_close_range, start, (unsigned int)sorted[i] - 1, 0) < 0 && errno != EBADF)
                _exit(126);
        }
        if ((unsigned int)sorted[i] >= start) start = (unsigned int)sorted[i] + 1;
    }
    if (syscall(SYS_close_range, start, UINT_MAX, 0) < 0 && errno != EBADF)
        _exit(126);
}

static int send_pidfd(int sock, pid_t pid, int pidfd) {
    struct {
        int32_t pid;
        int32_t status;
    } payload = { .pid = (int32_t)pid, .status = 0 };
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control;
    struct iovec iov = { .iov_base = &payload, .iov_len = sizeof(payload) };
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.bytes;
    msg.msg_controllen = sizeof(control.bytes);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &pidfd, sizeof(int));
    return sendmsg(sock, &msg, MSG_NOSIGNAL) == (ssize_t)sizeof(payload) ? 0 : -1;
}

int main(int argc, char **argv) {
    int cgroup_fd = -1, exec_fd = -1, notify_fd = -1, error_fd = -1;
    uid_t target_uid = (uid_t)-1;
    gid_t target_gid = (gid_t)-1;
    int keep[128];
    size_t keep_count = 0;
    int i = 1;

    while (i < argc && strcmp(argv[i], "--") != 0) {
        if (i + 1 >= argc) return 64;
        if (strcmp(argv[i], "--cgroup-fd") == 0) cgroup_fd = parse_fd(argv[i + 1]);
        else if (strcmp(argv[i], "--exec-fd") == 0) exec_fd = parse_fd(argv[i + 1]);
        else if (strcmp(argv[i], "--notify-fd") == 0) notify_fd = parse_fd(argv[i + 1]);
        else if (strcmp(argv[i], "--error-fd") == 0) error_fd = parse_fd(argv[i + 1]);
        else if (strcmp(argv[i], "--uid") == 0) { if (parse_uid(argv[i + 1], &target_uid)) return 64; }
        else if (strcmp(argv[i], "--gid") == 0) { if (parse_gid(argv[i + 1], &target_gid)) return 64; }
        else if (strcmp(argv[i], "--keep-fd") == 0) {
            int fd = parse_fd(argv[i + 1]);
            if (fd < 0 || keep_count >= 128) return 64;
            keep[keep_count++] = fd;
        } else return 64;
        i += 2;
    }
    if (i >= argc || strcmp(argv[i], "--") != 0 || i + 1 >= argc ||
        cgroup_fd < 0 || exec_fd < 0 || notify_fd < 0 || error_fd < 0 ||
        target_uid == (uid_t)-1 || target_gid == (gid_t)-1) return 64;
    char **child_argv = &argv[i + 1];

    /* Every descriptor role must be unambiguous. FD 3 is reserved for the
     * pinned executable in the worker; every passed descriptor is >= 4. */
    int fixed_fds[] = { cgroup_fd, exec_fd, notify_fd, error_fd };
    for (size_t a = 0; a < sizeof(fixed_fds) / sizeof(fixed_fds[0]); a++) {
        for (size_t b = a + 1; b < sizeof(fixed_fds) / sizeof(fixed_fds[0]); b++) {
            if (fixed_fds[a] == fixed_fds[b]) return 64;
        }
    }
    for (size_t a = 0; a < keep_count; a++) {
        if (keep[a] < 4) return 64;
        for (size_t b = 0; b < sizeof(fixed_fds) / sizeof(fixed_fds[0]); b++) {
            if (keep[a] == fixed_fds[b]) return 64;
        }
        for (size_t b = a + 1; b < keep_count; b++) {
            if (keep[a] == keep[b]) return 64;
        }
    }

    int fd_error = validate_fd_roles(
        cgroup_fd, exec_fd, notify_fd, error_fd, keep, keep_count
    );
    if (fd_error != 0) return 64;

    int identity_error = validate_runtime_identity(target_uid, target_gid);
    if (identity_error != 0) {
        ssize_t written = write(error_fd, &identity_error, sizeof(identity_error));
        if (written != (ssize_t)sizeof(identity_error)) return 74;
        return 65;
    }

    int pidfd = -1;
    struct clone_args_v0 args;
    memset(&args, 0, sizeof(args));
    args.flags = CLONE_PIDFD | CLONE_INTO_CGROUP;
    args.pidfd = (uint64_t)(uintptr_t)&pidfd;
    args.exit_signal = SIGCHLD;
    args.cgroup = (uint64_t)cgroup_fd;

    long child = syscall(SYS_clone3, &args, sizeof(args));
    if (child < 0) {
        int e = errno;
        ssize_t written = write(error_fd, &e, sizeof(e));
        if (written != (ssize_t)sizeof(e)) return 74;
        return 70;
    }
    if (child == 0) {
        /* No Python, allocation, logging, or nonessential runtime after clone3.
         * Recheck the inherited identity before any descriptor reaches execveat. */
        int child_identity_error = validate_runtime_identity(target_uid, target_gid);
        if (child_identity_error != 0) child_fail(error_fd, child_identity_error);

        /* The trusted helper installs NNP/seccomp before the untrusted payload.
         * Do not set NNP here: doing so could prevent the trusted Bubblewrap
         * bootstrap from establishing its user namespace on supported hosts. */
        if (exec_fd != 3) {
            if (dup3(exec_fd, 3, 0) < 0) child_fail(error_fd, errno);
        }
        int allow[130];
        size_t n = 0;
        allow[n++] = 3;
        allow[n++] = error_fd;
        for (size_t k = 0; k < keep_count; k++) {
            if (keep[k] == 3) continue;
            allow[n++] = keep[k];
        }
        close_unlisted(allow, n);
        /* Keep the error pipe available only until execveat succeeds. On an
         * exec failure child_fail() can still report errno; on success the
         * untrusted worker must not inherit this supervisor-owned channel. */
        int exec_flags = fcntl(3, F_GETFD);
        if (exec_flags < 0 || fcntl(3, F_SETFD, exec_flags | FD_CLOEXEC) < 0)
            child_fail(error_fd, errno);
        int error_flags = fcntl(error_fd, F_GETFD);
        if (error_flags < 0 || fcntl(error_fd, F_SETFD, error_flags | FD_CLOEXEC) < 0)
            child_fail(error_fd, errno);
        (void)syscall(SYS_execveat, 3, "", child_argv, environ, AT_EMPTY_PATH);
        child_fail(error_fd, errno);
    }

    if (pidfd < 0) {
        (void)kill((pid_t)child, SIGKILL);
        (void)waitpid((pid_t)child, NULL, 0);
        return 71;
    }
    if (send_pidfd(notify_fd, (pid_t)child, pidfd) < 0) {
        (void)syscall(SYS_pidfd_send_signal, pidfd, SIGKILL, NULL, 0);
        (void)waitpid((pid_t)child, NULL, 0);
        close(pidfd);
        return 72;
    }
    close(pidfd);
    int status = 0;
    while (waitpid((pid_t)child, &status, 0) < 0) {
        if (errno == EINTR) continue;
        return 73;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + (WIFSIGNALED(status) ? WTERMSIG(status) : 0);
}
