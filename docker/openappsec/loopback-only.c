// loopback-only PROGRAM: runs it with every TCP or UDP bind() moved to the loopback address.
//
// The open-appsec tuning service always listens on every interface and its API has no authentication. A container has
// no right to make a network namespace or firewall rules, but it may trace its own child: a seccomp filter stops the
// child at bind(), and the address is rewritten before the kernel reads it. Whatever cannot be rewritten is refused,
// and if tracing is not possible the program does not run at all. The child dies with this process.
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __x86_64__
#error "Only x86_64 is supported, like the open-appsec binaries"
#endif

static int confine(void) {
	struct sock_filter filter[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
		// The x32 numbers would slip past the comparisons below
		BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
		// io_uring can bind without the system call
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_setup, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_bind, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog program = { .len = sizeof(filter) / sizeof(filter[0]), .filter = filter };
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) return -1;
	return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program);
}

static int copy(pid_t pid, void *local, unsigned long long remote, size_t length, int write) {
	struct iovec here = { local, length };
	struct iovec there = { (void *)remote, length };
	ssize_t done = write ? process_vm_writev(pid, &here, 1, &there, 1, 0) : process_vm_readv(pid, &here, 1, &there, 1, 0);
	return done == (ssize_t)length ? 0 : -1;
}

// 0 when the address is now, or already was, one that only this machine reaches
static int rewrite(pid_t pid, unsigned long long address, unsigned long long length) {
	sa_family_t family;
	if (length < sizeof(family) || copy(pid, &family, address, sizeof(family), 0)) return -1;
	if (family == AF_UNIX || family == AF_NETLINK) return 0;
	if (family == AF_INET && length >= sizeof(struct sockaddr_in)) {
		struct sockaddr_in in;
		if (copy(pid, &in, address, sizeof(in), 0)) return -1;
		in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		return copy(pid, &in, address, sizeof(in), 1);
	}
	if (family == AF_INET6 && length >= sizeof(struct sockaddr_in6)) {
		struct sockaddr_in6 in6;
		if (copy(pid, &in6, address, sizeof(in6), 0)) return -1;
		if (IN6_IS_ADDR_LOOPBACK(&in6.sin6_addr)) return 0;
		// ::ffff:127.0.0.1, which a dual-stack socket accepts IPv4 loopback connections on
		memset(&in6.sin6_addr, 0, sizeof(in6.sin6_addr));
		in6.sin6_addr.s6_addr[10] = in6.sin6_addr.s6_addr[11] = 0xff;
		in6.sin6_addr.s6_addr[12] = 127;
		in6.sin6_addr.s6_addr[15] = 1;
		return copy(pid, &in6, address, sizeof(in6), 1);
	}
	return -1;
}

int main(int argc, char **argv) {
	if (argc < 2) return 2;
	pid_t child = fork();
	if (child < 0) return 1;
	if (child == 0) {
		if (ptrace(PTRACE_TRACEME, 0, 0, 0) || raise(SIGSTOP) || confine()) _exit(126);
		execv(argv[1], argv + 1);
		_exit(127);
	}
	int status;
	if (waitpid(child, &status, 0) != child || !WIFSTOPPED(status)) return 126;
	long options = PTRACE_O_TRACESECCOMP | PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK |
		PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL;
	if (ptrace(PTRACE_SETOPTIONS, child, 0, options) || ptrace(PTRACE_CONT, child, 0, 0)) {
		kill(child, SIGKILL);
		return 126;
	}
	for (;;) {
		pid_t pid = waitpid(-1, &status, __WALL);
		if (pid < 0) return 1;
		if (WIFEXITED(status) || WIFSIGNALED(status)) {
			if (pid != child) continue;
			return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
		}
		if (!WIFSTOPPED(status)) continue;
		int signal = WSTOPSIG(status);
		int event = status >> 16;
		if (event == PTRACE_EVENT_SECCOMP) {
			struct user_regs_struct regs;
			if (ptrace(PTRACE_GETREGS, pid, 0, &regs)) return 1;
			if (rewrite(pid, regs.rsi, regs.rdx)) {
				regs.orig_rax = -1;
				regs.rax = -EACCES;
				if (ptrace(PTRACE_SETREGS, pid, 0, &regs)) return 1;
			}
			signal = 0;
		} else if (event || signal == SIGSTOP || signal == SIGTRAP) {
			signal = 0;
		}
		// A thread that has just exited is reported by the next waitpid
		ptrace(PTRACE_CONT, pid, 0, signal);
	}
}
