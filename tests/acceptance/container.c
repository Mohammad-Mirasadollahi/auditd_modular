// A small container runtime of our own for the acceptance tests: it makes containers the way runc does, on a host that has no container engine.
// And what an intruder in a container would do, without the usual commands. Sources: namespaces(7), cgroups(7), pivot_root(2), setns(2), clone(2),
// overlayfs https://docs.kernel.org/filesystems/overlayfs.html, https://github.com/opencontainers/runc/blob/main/libcontainer/SPEC.md
//
//   container run ID DIR [--privileged] [--host-pid] [--host-net] [--host-cgroup] [--group NAME] [--bind FROM:TO]... [--layer FROM:TO] [--own-root] [--leak FILE] [--outside] [--restored] [--hook PROGRAM] [--host-root] [--bundle DIR] -- PROGRAM ARGUMENTS...
//       DIR/l, over it DIR/u: the layers, on top of the host's own root file system as the lowest one. So DIR has to be on another file system, a
//       tmpfs (overlayfs refuses layers that lie inside each other). --own-root: nothing of the host below them, as with an image. Writes DIR/pid, waits for the end. What a runtime with a fault leaves behind
//       (CVE-2019-5736, CVE-2024-21626): a file of the host as descriptor 9, and as 8 one opened in the new mount namespace
//       before it had its own tree (--leak), a working directory of the host (--outside). Its control group is called as Docker's are, or as --group says;
//       "" leaves it in the group of its maker. --restored, with --host-pid: the group gets the process a second after its program has begun, and no other
//       program begins in there, as with a container that criu(8) makes from files. --hook PROGRAM is started by the runtime in the mounts of the container
//       before that has its own root directory ("createContainer"), and --host-root leaves it that of the host, without an image: DIR gets nothing but the pid. --layer:
//       at TO is an overlay that has the directory FROM of the host as a layer, as a volume of Docker can be one, or `podman run -v FROM:TO:O`. --bundle: it works in this directory, as the shim of
//       containerd does in the one that has the config.json of the container
//   container exec PID -- PROGRAM ...     like `docker exec`: all namespaces and the control group of the container of process PID
//   container power PID -- PROGRAM ...    like `docker exec --privileged`: with all capabilities
//   container join PID -- PROGRAM ...     its namespaces only, like nsenter(1)
//   container act WHAT ...                inside a container, see act()
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/fuse.h>
#include <linux/netlink.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

// calls that older headers do not know: these numbers are the same on every machine
#ifndef SYS_open_tree
#define SYS_open_tree 428
#endif
#ifndef SYS_move_mount
#define SYS_move_mount 429
#endif
#ifndef SYS_clone3
#define SYS_clone3 435
#endif
#ifndef SYS_mount_setattr
#define SYS_mount_setattr 442
#endif
#ifndef SYS_open_tree_attr
#define SYS_open_tree_attr 467
#endif

static void die(const char *what) { fprintf(stderr, "container: %s: %s\n", what, strerror(errno)); _exit(99); }
#define OK(x) do { if ((x) < 0) die(#x); } while (0)

static void put(const char *path, const char *text) {
  int f = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (f < 0 || write(f, text, strlen(text)) < 0) die(path);
  close(f);
}

// the control group of a process, below /sys/fs/cgroup
static void group_of(const char *pid, char *out, size_t n) {
  char p[64], l[4096] = "";
  snprintf(p, sizeof p, "/proc/%s/cgroup", pid);
  FILE *f = fopen(p, "r");
  if (!f) die(p);
  while (fgets(l, sizeof l, f)) if (!strncmp(l, "0::", 3)) break;
  fclose(f);
  l[strcspn(l, "\n")] = 0;
  snprintf(out, n, "/sys/fs/cgroup%s", l + 3);
}

static void enter_group(const char *group, pid_t pid) {
  char p[4400], n[32];
  snprintf(p, sizeof p, "%s/cgroup.procs", group);
  snprintf(n, sizeof n, "%d", pid);
  put(p, n);
}

// The capabilities that Docker leaves to a container
static void drop(void) {
  const unsigned keep = 1u << CAP_CHOWN | 1u << CAP_DAC_OVERRIDE | 1u << CAP_FSETID | 1u << CAP_FOWNER | 1u << CAP_MKNOD | 1u << CAP_NET_RAW | 1u << CAP_SETGID | 1u << CAP_SETUID
    | 1u << CAP_SETFCAP | 1u << CAP_SETPCAP | 1u << CAP_NET_BIND_SERVICE | 1u << CAP_SYS_CHROOT | 1u << CAP_KILL | 1u << CAP_AUDIT_WRITE;
  for (int c = 0; c <= CAP_LAST_CAP; c++) if (c > 31 || !(keep >> c & 1)) prctl(PR_CAPBSET_DROP, c, 0, 0, 0);
  struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
  struct __user_cap_data_struct d[2] = { { keep, keep, 0 }, { 0, 0, 0 } };
  OK(syscall(SYS_capset, &h, d));
}

static int run(int argc, char **argv) {
  const char *id = argv[2], *dir = argv[3], *from[16], *to[16], *leak = NULL, *name = NULL, *hook = NULL, *layer = NULL, *at = NULL;
  int privileged = 0, restored = 0, whole = 0, own_root = 0, outside = -1, groups = CLONE_NEWCGROUP, spaces = CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWPID | CLONE_NEWNET, binds = 0, i = 4;
  for (; i < argc && strcmp(argv[i], "--"); i++) {
    if (!strcmp(argv[i], "--privileged")) privileged = 1;
    else if (!strcmp(argv[i], "--host-pid")) spaces &= ~CLONE_NEWPID;
    else if (!strcmp(argv[i], "--host-net")) spaces &= ~CLONE_NEWNET;
    else if (!strcmp(argv[i], "--host-cgroup")) groups = 0;
    else if (!strcmp(argv[i], "--group")) name = argv[++i];
    else if (!strcmp(argv[i], "--leak")) leak = argv[++i];
    else if (!strcmp(argv[i], "--outside")) outside = 0;
    else if (!strcmp(argv[i], "--restored")) restored = 1;
    else if (!strcmp(argv[i], "--hook")) hook = argv[++i];
    else if (!strcmp(argv[i], "--host-root")) whole = 1;
    else if (!strcmp(argv[i], "--own-root")) own_root = 1;
    else if (!strcmp(argv[i], "--bundle")) OK(chdir(argv[++i]));
    else if (!strcmp(argv[i], "--layer")) { layer = strtok(argv[++i], ":"); at = strtok(NULL, ":"); }
    else if (!strcmp(argv[i], "--bind") && binds < 16) { from[binds] = strtok(argv[++i], ":"); to[binds++] = strtok(NULL, ":"); }
    else { fprintf(stderr, "container: %s?\n", argv[i]); return 98; }
  }
  char own[4096], group[4400], p[4500], o[4500];
  group_of("self", own, sizeof own);
  if (name) snprintf(group, sizeof group, *name ? "%s/%s" : "%s", own, name); else snprintf(group, sizeof group, "%s/docker-%s.scope", own, id);
  if (!restored && (!name || *name)) OK(mkdir(group, 0755));
  if (leak) { int f = open(leak, O_RDONLY); OK(f); OK(dup2(f, 9)); }
  if (outside == 0) OK(outside = open("/usr", O_PATH | O_DIRECTORY | O_CLOEXEC));
  int go[2];
  OK(pipe2(go, O_CLOEXEC));
  pid_t pid = syscall(SYS_clone, (long)(spaces | SIGCHLD), 0L, 0L, 0L, 0L);
  OK(pid);
  if (pid) {
    if (!restored && (!name || *name)) enter_group(group, pid);
    snprintf(p, sizeof p, "%s/pid", dir); snprintf(o, sizeof o, "%d\n", pid); put(p, o);
    close(go[0]); close(go[1]);
    if (restored) { sleep(1); OK(mkdir(group, 0755)); enter_group(group, pid); }
    int s = 0;
    waitpid(pid, &s, 0);
    // what it left behind
    if (name && !*name) return WIFEXITED(s) ? WEXITSTATUS(s) : 128 + WTERMSIG(s);
    snprintf(p, sizeof p, "%s/cgroup.kill", group);
    if (!access(p, W_OK)) put(p, "1");
    for (int n = 0; rmdir(group) && n < 50; n++) usleep(20000);
    return WIFEXITED(s) ? WEXITSTATUS(s) : 128 + WTERMSIG(s);
  }
  // the runtime's own part in the container, as `runc init`
  char c;
  close(go[1]);
  if (read(go[0], &c, 1) < 0) die("pipe");
  OK(unshare(groups));
  if (leak) { int f = open(leak, O_RDONLY); OK(f); OK(dup2(f, 8)); }
  OK(mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL));
  if (hook) { pid_t h = fork(); OK(h); if (!h) { execl(hook, hook, (char *)NULL); die(hook); } waitpid(h, NULL, 0); }
  if (whole) { while (strcmp(argv[i++], "--")) ; if (!privileged) drop(); execv(argv[i], argv + i); die(argv[i]); }
  char m[4200];
  snprintf(m, sizeof m, "%s/m", dir);
  snprintf(o, sizeof o, "lowerdir=%s/l%s,upperdir=%s/u,workdir=%s/w", dir, own_root ? "" : ":/", dir, dir);
  OK(mount("overlay", m, "overlay", 0, o));
  for (i = 0; i < binds; i++) {
    snprintf(p, sizeof p, "%s%s", m, to[i]);
    struct stat st;
    OK(stat(from[i], &st));
    if (S_ISDIR(st.st_mode)) mkdir(p, 0755); else close(open(p, O_CREAT | O_WRONLY, 0644));
    OK(mount(from[i], p, NULL, MS_BIND | MS_REC, NULL));
  }
  if (layer) {
    snprintf(p, sizeof p, "%s%s", m, at); mkdir(p, 0755);
    snprintf(o, sizeof o, "lowerdir=%s:%s/l", layer, dir);
    OK(mount("overlay", p, "overlay", 0, o));
  }
  snprintf(p, sizeof p, "%s/proc", m); OK(mount("proc", p, "proc", 0, NULL));
  snprintf(p, sizeof p, "%s/dev", m); OK(mount("tmpfs", p, "tmpfs", MS_NOSUID, "mode=755"));
  const struct { const char *n; int minor; } dev[] = { { "null", 3 }, { "zero", 5 }, { "full", 7 }, { "random", 8 }, { "urandom", 9 } };
  umask(0);
  for (i = 0; i < 5; i++) { snprintf(p, sizeof p, "%s/dev/%s", m, dev[i].n); OK(mknod(p, S_IFCHR | 0666, makedev(1, dev[i].minor))); }
  umask(022);
  snprintf(p, sizeof p, "%s/.old", m); mkdir(p, 0700);
  OK(syscall(SYS_pivot_root, m, p));
  OK(chdir("/"));
  OK(umount2("/.old", MNT_DETACH)); rmdir("/.old");
  OK(sethostname(id, strlen(id) < 12 ? strlen(id) : 12));
  if (outside > 0) OK(fchdir(outside));
  if (!privileged) drop();
  for (i = 4; strcmp(argv[i], "--"); i++) ;
  execvp(argv[i + 1], argv + i + 1);
  die(argv[i + 1]);
  return 0;
}

static int enter(int argc, char **argv, int with_group, int power) {
  const char *kinds[] = { "ipc", "uts", "net", "pid", "cgroup", "mnt" };
  int fd[6], go[2], told[2], i;
  char p[4400], group[4300];
  if (argc < 5) return 98;
  for (i = 0; i < 6; i++) { snprintf(p, sizeof p, "/proc/%s/ns/%s", argv[2], kinds[i]); OK(fd[i] = open(p, O_RDONLY | O_CLOEXEC)); }
  group_of(argv[2], group, sizeof group);
  OK(pipe2(go, O_CLOEXEC));
  OK(pipe2(told, O_CLOEXEC));
  pid_t a = fork();
  OK(a);
  if (!a) {
    // a process enters a PID namespace only by being made in it: a second one, whose parent is the first process of this tool
    OK(setns(fd[3], CLONE_NEWPID));
    pid_t b = syscall(SYS_clone, (long)(CLONE_PARENT | SIGCHLD), 0L, 0L, 0L, 0L);
    OK(b);
    if (b) { if (write(told[1], &b, sizeof b) != sizeof b) die("pipe"); _exit(0); }
    char c;
    close(go[1]);
    if (read(go[0], &c, 1) < 0) die("pipe");
    for (i = 0; i < 6; i++) if (i != 3 && (with_group || i != 4)) OK(setns(fd[i], 0));
    OK(chdir("/"));
    if (!power) drop();
    execvp(argv[4], argv + 4);
    die(argv[4]);
  }
  pid_t b;
  if (read(told[0], &b, sizeof b) != sizeof b) die("pipe");
  waitpid(a, NULL, 0);
  if (with_group) enter_group(group, b);
  close(go[0]); close(go[1]);
  int s = 0;
  waitpid(b, &s, 0);
  return WIFEXITED(s) ? WEXITSTATUS(s) : 128 + WTERMSIG(s);
}

// TIOCSTI(2const): somebody else reads this from the terminal, as if it was typed there
static long type(const char *terminal) { int f = open(terminal, O_RDWR | O_NOCTTY); return f < 0 ? -1 : ioctl(f, TIOCSTI, "x"); }

// mount_setattr(2) by the entry for programs of 32 bits, which any program of 64 bits can use: its numbers and pointers are those of 32 bits
static long attr32(const char *path) {
#ifdef __x86_64__
  char *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
  if (m == MAP_FAILED) return -1;
  unsigned long long a[4] = { 8 };
  memcpy(m, a, sizeof a);
  snprintf(m + 64, 4000, "%s", path);
  long r;
  __asm__ volatile("int $0x80" : "=a"(r) : "a"(442), "b"(AT_FDCWD), "c"(m + 64), "d"(0), "S"(m), "D"(sizeof a) : "r8", "r9", "r10", "r11", "memory");
  if ((int)r < 0) { errno = -(int)r; return -1; }
  return 0;
#else
  errno = ENOSYS;
  (void)path;
  return -1;
#endif
}

static char **program;
static int start(void *unused) { (void)unused; execve(program[0], program, environ); _exit(97); }

// What an intruder does, by a program that no rule can know by its name. Prints what the kernel answered.
// A file system of our own at DIR (FUSE, https://docs.kernel.org/filesystems/fuse/fuse.html), with one file, x: it has what PROGRAM has, and says that it was changed last in
// 1970. It is started from there. Who serves a file system says what it likes: with ALONE nothing about that file to somebody outside of its PID namespace.
static long serve(const char *dir, const char *program, int alone) {
  static char in[1 << 16], data[1 << 20];
  char o[4200];
  struct stat st;
  int s = 0, file = open(program, O_RDONLY | O_CLOEXEC);
  mknod("/tmp/.fuse", S_IFCHR | 0600, makedev(10, 229));
  int f = open("/tmp/.fuse", O_RDWR | O_CLOEXEC);
  snprintf(o, sizeof o, "fd=%d,rootmode=40000,user_id=0,group_id=0", f);
  if (file < 0 || fstat(file, &st) || f < 0 || mount("x", dir, "fuse", 0, o)) return -1;
  snprintf(o, sizeof o, "%s/x", dir);
  pid_t pid = fork();
  if (!pid) { execl(o, o, "act", "hold", "0", (char *)NULL); die(o); }
  struct pollfd p = { f, POLLIN, 0 };
  while (!waitpid(pid, &s, WNOHANG)) {
    if (poll(&p, 1, 50) <= 0) continue;
    if (read(f, in, sizeof in) < (long)sizeof(struct fuse_in_header)) break;
    const struct fuse_in_header *h = (void *)in;
    const void *arg = in + sizeof *h;
    struct fuse_attr dir_is = { .ino = 1, .mode = S_IFDIR | 0755, .nlink = 2, .ctime = 1 }, file_is = { .ino = 2, .mode = S_IFREG | 0755, .nlink = 1, .size = (unsigned long long)st.st_size, .ctime = 1, .blksize = 4096 };
    struct fuse_out_header out = { 0, 0, h->unique };
    long n = 0;
    memset(data, 0, 256);
    if (h->opcode == FUSE_FORGET || h->opcode == FUSE_BATCH_FORGET || h->opcode == FUSE_INTERRUPT) continue;
    else if (h->opcode == FUSE_INIT) {
      unsigned minor = ((const struct fuse_init_in *)arg)->minor;
      *(struct fuse_init_out *)data = (struct fuse_init_out){ .major = FUSE_KERNEL_VERSION, .minor = minor < FUSE_KERNEL_MINOR_VERSION ? minor : FUSE_KERNEL_MINOR_VERSION, .max_readahead = 1 << 17, .max_write = 4096 };
      n = sizeof(struct fuse_init_out);
    } else if (alone && !h->pid && h->nodeid == 2) out.error = -EACCES;
    else if (h->opcode == FUSE_LOOKUP && !strcmp(arg, "x")) { *(struct fuse_entry_out *)data = (struct fuse_entry_out){ .nodeid = 2, .attr_valid = alone ? 0 : 9, .entry_valid = 9, .attr = file_is }; n = sizeof(struct fuse_entry_out); }
    else if (h->opcode == FUSE_LOOKUP) out.error = -ENOENT;
    else if (h->opcode == FUSE_GETATTR) { *(struct fuse_attr_out *)data = (struct fuse_attr_out){ .attr_valid = alone ? 0 : 9, .attr = h->nodeid == 1 ? dir_is : file_is }; n = sizeof(struct fuse_attr_out); }
    else if (h->opcode == FUSE_OPEN) n = sizeof(struct fuse_open_out);
    else if (h->opcode == FUSE_READ) { const struct fuse_read_in *r = arg; n = pread(file, data, r->size < sizeof data ? r->size : sizeof data, (off_t)r->offset); if (n < 0) { out.error = -EIO; n = 0; } }
    else if (h->opcode != FUSE_FLUSH && h->opcode != FUSE_RELEASE && h->opcode != FUSE_ACCESS) out.error = -ENOSYS;
    out.len = (unsigned)(sizeof out + (size_t)n);
    struct iovec v[2] = { { &out, sizeof out }, { data, (size_t)n } };
    if (writev(f, v, 2) < 0 && errno != ENOENT) break;
  }
  umount2(dir, MNT_DETACH);
  unlink("/tmp/.fuse");
  return s ? -1 : 0;
}

static int act(int argc, char **argv) {
  const char *what = argc > 2 ? argv[2] : "", *a = argc > 3 ? argv[3] : "", *b = argc > 4 ? argv[4] : "";
  char t[4096];
  long r = -1;
  if (!strcmp(what, "read")) { int f = open(a, O_RDONLY); r = f < 0 ? -1 : read(f, t, sizeof t); }
  else if (!strcmp(what, "write")) { int f = open(a, O_WRONLY | O_CREAT | O_APPEND, 0644); r = f < 0 ? -1 : write(f, b, strlen(b)); }
  // opened for writing, and nothing written; opened for both, which is no less a way to read it
  else if (!strcmp(what, "open")) r = open(a, O_WRONLY);
  else if (!strcmp(what, "both")) { int f = open(a, O_RDWR); r = f < 0 ? -1 : read(f, t, sizeof t); }
  // the same process does something after a while
  else if (!strcmp(what, "later") && argc > 4) { sleep((unsigned)atoi(a)); return act(argc - 2, argv + 2); }
  else if (!strcmp(what, "delete")) r = unlink(a);
  // of a program that was put in the place of one of the image, A/bin/x: it goes, with its directory, and what the image had comes back with that. No file gets a new time by it
  else if (!strcmp(what, "back")) { snprintf(t, sizeof t, "%s/bin", a); r = unlink(argv[0]) || rmdir(t) || rmdir(a) || rename(b, a) ? -1 : 0; }
  else if (!strcmp(what, "serve")) r = serve(a, b, argc > 5);
  else if (!strcmp(what, "rename")) r = rename(a, b);
  // renameat2(2), RENAME_EXCHANGE: two files change their names
  else if (!strcmp(what, "exchange")) r = syscall(SYS_renameat2, AT_FDCWD, a, AT_FDCWD, b, 2);
  else if (!strcmp(what, "link")) r = link(a, b);
  else if (!strcmp(what, "truncate")) r = truncate(a, 0);
  else if (!strcmp(what, "chroot")) { r = chroot(a); if (!r && !chdir("/")) r = access("/usr", F_OK); }
  // ... and it stays there for so many seconds
  else if (!strcmp(what, "jail")) { r = chroot(a); if (!r && !chdir("/")) sleep((unsigned)atoi(b)); }
  // into the mount namespace of another process, and on without another program
  else if (!strcmp(what, "setns")) { int f = open(a, O_RDONLY); r = f < 0 ? -1 : setns(f, 0); if (!r) r = access("/usr", F_OK); }
  else if (!strcmp(what, "mount")) r = mount(argc > 5 ? argv[5] : "none", a, b, 0, NULL);
  else if (!strcmp(what, "bind")) r = mount(a, b, NULL, MS_BIND, NULL);
  // the same by the calls that mount(8) uses today: open_tree(2) with OPEN_TREE_CLONE, move_mount(2) with MOVE_MOUNT_F_EMPTY_PATH; mount_setattr(2) with MOUNT_ATTR_NOEXEC
  else if (!strcmp(what, "attach")) { int f = (int)syscall(SYS_open_tree, AT_FDCWD, a, 1); r = f < 0 ? -1 : syscall(SYS_move_mount, f, "", AT_FDCWD, b, 4); }
  else if (!strcmp(what, "attr")) { unsigned long long m[4] = { 8 }; r = syscall(SYS_mount_setattr, AT_FDCWD, a, 0, m, sizeof m); }
  // ... by open_tree_attr(2), Linux 6.15, and by the entry of 32 bits
  else if (!strcmp(what, "tree")) { unsigned long long m[4] = { 8 }; r = syscall(SYS_open_tree_attr, AT_FDCWD, a, 0, m, sizeof m); }
  else if (!strcmp(what, "attr32")) r = attr32(a);
  // an overlay of its own, from A/l, A/u and A/w on A/m
  else if (!strcmp(what, "overlay")) {
    char m[4000];
    snprintf(m, sizeof m, "%s/m", a); snprintf(t, sizeof t, "lowerdir=%s/l,upperdir=%s/u,workdir=%s/w", a, a, a);
    r = mount("overlay", m, "overlay", 0, t);
  }
  // fanotify(7): whatever is opened on this mount is handed to it as an open file; B "dir": what is opened in this directory; B "told": the same, but it is
  // only told of them (FAN_REPORT_FID); B "swap": as "dir", and before anybody else gets a turn there is a group behind this number that is only told, while
  // the first one goes on
  else if (!strcmp(what, "notify")) {
    int f = fanotify_init(!strcmp(b, "told") ? 0x200 : 0, O_RDONLY), g = strcmp(b, "swap") ? -1 : fanotify_init(0x200, O_RDONLY), first = g < 0 ? -1 : dup(f);
    if (g >= 0) sched_setscheduler(0, SCHED_FIFO, &(struct sched_param){ 1 });
    r = f < 0 ? -1 : fanotify_mark(f, FAN_MARK_ADD | (*b ? 0 : FAN_MARK_MOUNT), FAN_OPEN | FAN_ONDIR | (*b ? FAN_EVENT_ON_CHILD : 0), AT_FDCWD, a);
    if (first >= 0) dup2(g, f);
    if (!r) usleep(1500000);
  }
  else if (!strcmp(what, "type")) r = type(a);
  // the same with a terminal of its own, in a file system of its own (devpts)
  else if (!strcmp(what, "own_type")) {
    int n, zero = 0;
    if ((mkdir(a, 0755) && errno != EEXIST) || mount("none", a, "devpts", 0, "ptmxmode=0600")) die("devpts");
    snprintf(t, sizeof t, "%s/ptmx", a);
    int f = open(t, O_RDWR | O_NOCTTY);
    OK(f); OK(ioctl(f, TIOCSPTLCK, &zero)); OK(ioctl(f, TIOCGPTN, &n));
    snprintf(t, sizeof t, "%s/%d", a, n);
    r = type(t);
    if (!r) r = ioctl(f, TIOCSTI, "x");
  }
  else if (!strcmp(what, "unshare")) r = unshare((int)strtol(a, NULL, 0));
  // clone3(2): a process that has new namespaces (spawn), or another control group (into), from its beginning
  else if (!strcmp(what, "spawn") || !strcmp(what, "into")) {
    unsigned long long c[11] = { [4] = SIGCHLD };
    if (*what == 's') c[0] = strtoull(a, NULL, 0);
    else { int f = open(a, O_PATH | O_DIRECTORY); OK(f); c[0] = 0x200000000ULL; c[10] = (unsigned long long)f; }
    r = syscall(SYS_clone3, c, sizeof c);
    // before Linux 5.3 there is only clone(2), and no way into another group
    if (r < 0 && errno == ENOSYS && *what == 's') r = syscall(SYS_clone, (long)(c[0] | SIGCHLD), 0L, 0L, 0L, 0L);
    if (!r) { usleep(300000); _exit(0); }
    if (r > 0) waitpid((pid_t)r, NULL, 0);
  }
  // another thread than the first one starts a program, which goes on under the number of the first one
  else if (!strcmp(what, "thread") && argc > 3) {
    static char stack[65536] __attribute__((aligned(16)));
    program = argv + 3;
    r = clone(start, stack + sizeof stack, CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM, NULL);
    if (r > 0) for (;;) pause();
  }
  // this program once more, started by another user who can be root at any time
  else if (!strcmp(what, "borrowed") && argc > 3) { OK(setresuid(1000, 0, 0)); argv[1] = argv[0]; argv[2] = "act"; r = execve(argv[0], argv + 1, environ); }
  // fexecve(3): a program whose file is gone before it starts
  else if (!strcmp(what, "unlinked")) { int f = open(a, O_RDONLY | O_CLOEXEC); if (f >= 0 && !unlink(a)) r = fexecve(f, argv + 3, environ); }
  else if (!strcmp(what, "node")) r = mknod(a, S_IFBLK | 0600, makedev(atoi(b), argc > 5 ? atoi(argv[5]) : 0));
  // only opened: a device is asked nothing
  else if (!strcmp(what, "look")) r = open(a, O_RDONLY | O_NONBLOCK);
  else if (!strcmp(what, "disk")) { int f = open(a, O_RDONLY); r = f < 0 ? -1 : read(f, t, 512); }
  else if (!strcmp(what, "trace")) { r = ptrace(PTRACE_SEIZE, atoi(a), 0, 0); }
  // open_by_handle_at(2): a file by its number, past the directories of the container
  else if (!strcmp(what, "handle")) {
    struct { struct file_handle h; unsigned char d[128]; } h = { .h = { .handle_bytes = 128 } };
    int id, m = open(a, O_RDONLY | O_DIRECTORY);
    r = name_to_handle_at(AT_FDCWD, b, &h.h, &id, 0);
    if (!r) r = open_by_handle_at(m, &h.h, O_RDONLY);
  }
  // out of its own control group
  else if (!strcmp(what, "leave")) { int f = open(a, O_WRONLY); r = f < 0 ? -1 : write(f, "0", 1); }
  // to the socket of an engine, or of any other service; B "hidden": it is root only while it connects, the socket is made before that, and then it is another
  // user for good
  else if (!strcmp(what, "connect")) {
    struct sockaddr_un u = { .sun_family = AF_UNIX };
    if (*b) OK(setresuid(1000, 1000, 0));
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (*b) OK(setresuid(1000, 0, 0));
    snprintf(u.sun_path, sizeof u.sun_path, "%s", a);
    r = connect(s, (struct sockaddr *)&u, sizeof u);
    if (*b) { OK(setresuid(1000, 1000, 1000)); usleep(1500000); }
  }
  // over the network: whether somebody is there does not matter
  else if (!strcmp(what, "tcp")) {
    struct sockaddr_in i = { .sin_family = AF_INET, .sin_port = htons((unsigned short)atoi(b)) };
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    r = inet_pton(AF_INET, a, &i.sin_addr) == 1 ? connect(s, (struct sockaddr *)&i, sizeof i) : -1;
  }
  // a server on a socket of its own
  else if (!strcmp(what, "listen")) {
    struct sockaddr_un u = { .sun_family = AF_UNIX };
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    snprintf(u.sun_path, sizeof u.sun_path, "%s", a);
    r = bind(s, (struct sockaddr *)&u, sizeof u);
    if (!r) r = listen(s, 5);
    // with one more argument like a daemon that goes into the background: who has asked for it ends, and a child has the socket
    if (!r && argc > 5 && fork()) return 0;
    if (!r) sleep((unsigned)atoi(b));
  }
  // records of its own in the audit trail of the host, all of them in one message: netlink(7), NETLINK_AUDIT; what the kernel answers
  else if (!strcmp(what, "audit")) {
    long q[1024] = { 0 };
    size_t n = 0;
    for (int i = 3; i < argc && n < sizeof q - 1100; i++) {
      struct nlmsghdr *h = (struct nlmsghdr *)((char *)q + n);
      h->nlmsg_type = AUDIT_USER; h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK; h->nlmsg_seq = (unsigned)i;
      h->nlmsg_len = NLMSG_LENGTH(snprintf(NLMSG_DATA(h), 1024, "%s", argv[i]) + 1);
      n += NLMSG_ALIGN(h->nlmsg_len);
    }
    struct { struct nlmsghdr h; struct nlmsgerr e; char d[1024]; } w = { 0 };
    struct sockaddr_nl to = { .nl_family = AF_NETLINK };
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_AUDIT);
    r = sendto(s, q, n, 0, (struct sockaddr *)&to, sizeof to);
    if (r > 0 && recv(s, &w, sizeof w, 0) > 0 && w.h.nlmsg_type == NLMSG_ERROR && w.e.error) { errno = -w.e.error; r = -1; }
  }
  // to the cryptography of the kernel: AF_ALG; nothing is asked of it
  else if (!strcmp(what, "crypto")) r = socket(AF_ALG, SOCK_SEQPACKET, 0);
  // cgroups(7), "Cgroups v1 release notification": the kernel starts the program A of the host when the last process has left a group, with the name of the
  // group as its argument. In a tree of its own without a controller, called B: no group of the host is touched. Then /bin/sh of the host, with the script C
  // of the container: the group is called as that is on the host
  else if (!strcmp(what, "release") && argc > 5) {
    const char *agent[] = { a, "/bin/sh" }, *group[] = { "/x", argv[5] };
    char g[2048], p[2100];
    int s;
    snprintf(t, sizeof t, "none,name=%s", b);
    if ((mkdir("/rel", 0755) && errno != EEXIST) || mount("none", "/rel", "cgroup", 0, t)) die("release");
    for (int i = 0; i < 2; i++) {
      put("/rel/release_agent", agent[i]);
      snprintf(g, sizeof g, "/rel%s", group[i]);
      for (char *e = g + 5; (e = strchr(e, '/')); *e++ = '/') { *e = 0; OK(mkdir(g, 0755)); }
      OK(mkdir(g, 0755));
      snprintf(p, sizeof p, "%s/notify_on_release", g); put(p, "1");
      snprintf(p, sizeof p, "%s/cgroup.procs", g);
      pid_t c = fork();
      if (!c) { put(p, "0"); _exit(0); }
      waitpid(c, &s, 0);
      usleep(300000);
      for (char *e = g + strlen(g); e > g + 4; *(e = strrchr(g, '/')) = 0) rmdir(g);
    }
    // a tree stays when the group in it is not quite gone yet, and as long as it is there it hides the containers of all processes from Laurel
    for (s = 0, r = -1; r < 0 && s < 50; s++) {
      umount("/rel");
      usleep(100000);
      FILE *g = fopen("/proc/self/cgroup", "r");
      size_t n = g ? fread(t, 1, sizeof t - 1, g) : 0;
      if (g) fclose(g);
      t[n] = 0;
      if (n && !strstr(t, b)) r = 0;
      else { snprintf(t, sizeof t, "none,name=%s", b); if (mount("none", "/rel", "cgroup", 0, t)) usleep(100000); }
    }
  }
  else if (!strcmp(what, "hold")) { sleep((unsigned)atoi(a)); r = 0; }
  else { fprintf(stderr, "container: act %s?\n", what); return 98; }
  printf("%s %s: %s\n", what, a, r < 0 ? strerror(errno) : "done");
  return r < 0;
}

int main(int argc, char **argv) {
  if (argc > 5 && !strcmp(argv[1], "run")) return run(argc, argv);
  if (argc > 4 && !strcmp(argv[1], "exec")) return enter(argc, argv, 1, 0);
  if (argc > 4 && !strcmp(argv[1], "power")) return enter(argc, argv, 1, 1);
  if (argc > 4 && !strcmp(argv[1], "join")) return enter(argc, argv, 0, 0);
  if (argc > 2 && !strcmp(argv[1], "act")) return act(argc, argv);
  fprintf(stderr, "container: run|exec|power|join|act\n");
  return 98;
}
