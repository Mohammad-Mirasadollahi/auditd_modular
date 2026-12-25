/* A program of no package for tests 111 to 115 (docs/stealth-roadmap.md). Built by the test, needs only libc.
 * stealth WAY [ARG..]: waits (hold SECONDS), leaves its parent, ignores signals, writes over its arguments, locks a file, runs code
 * from memory, asks to be traced, writes a program into a file, sleeps for long. With the name java it takes any arguments, and asks to be
 * traced. Nothing leaves the host. */
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <time.h>
#include <unistd.h>

static void hold(int s) { while (s-- > 0) { struct timespec t = {1, 0}; nanosleep(&t, 0); } }

int main(int n, char **a)
{
	const char *way = n > 1 ? a[1] : "hold", *name = strrchr(a[0], '/');
	if (name && !strcmp(name, "/java")) way = "traced";
	if (!strcmp(way, "orphan")) {
		if (fork()) return 0;
		hold(9);
	} else if (!strcmp(way, "ignore")) {
		signal(SIGHUP, SIG_IGN); signal(SIGTERM, SIG_IGN); hold(9);
	} else if (!strcmp(way, "rewrite")) {
		sleep(1); memset(a[1], 'x', strlen(a[1])); hold(9);
	} else if (!strcmp(way, "lock")) {
		int fd = open(a[2], O_RDWR | O_CREAT, 0600);
		if (fd < 0 || flock(fd, LOCK_EX | LOCK_NB)) return 1;
		hold(9);
	} else if (!strcmp(way, "memory")) {
		unsigned char *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		p[0] = 0xc3;
		mprotect(p, 4096, PROT_READ | PROT_EXEC); hold(9);
	} else if (!strcmp(way, "traced")) {
		return ptrace(PTRACE_TRACEME, 0, 0, 0) < 0;
	} else if (!strcmp(way, "delay")) {
		struct timespec t = {600, 0}; nanosleep(&t, 0);
	} else if (!strcmp(way, "drop")) { /* a program carried inside, written out: from memory here, no file is opened for it */
		static char b[1 << 20];
		size_t m = fread(b, 1, sizeof b, stdin);
		int fd = open(a[2], O_WRONLY | O_CREAT | O_TRUNC, 0755);
		if (write(fd, b, m) != (ssize_t)m) return 1;
		close(fd);
	} else
		hold(n > 2 ? atoi(a[2]) : 0);
	return 0;
}
