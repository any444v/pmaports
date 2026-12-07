/*
 * qseefs: the file services QSEE trusted applications call back into, served
 * from a directory, through the QSEECOM TEE driver's supplicant interface
 * (/dev/teepriv0, kernel branch tulip-7.3-fp). What qseecomd does on Android for
 * these two listeners:
 *
 *   10      QSEE file system (qsee_sfs_*, tzfs): open/read/write/close/... on a
 *           descriptor, one call per operation
 *   28672   GP file system (GlobalPlatform persistent objects): whole reads,
 *           writes, deletes and renames by name
 *
 *   qseefs [-r ROOT] [-q] [-l ID]...
 *
 * The applications ask for Android paths (/persist/data/..., /data/vendor/...);
 * they are kept under ROOT (default /var/lib/qseefs), with the same names. A
 * path with a ".." component is refused. -l ID registers one more listener whose
 * requests are only logged and failed, to see who calls what.
 *
 * One process serves every listener (the driver allows one receiver). Run as
 * root, before the application needs storage; a request nobody answers fails
 * after 10 s in the driver, and a listener nobody registered fails at once.
 *
 * Layouts (offsets in the listener's buffer; the reply goes over the request):
 *
 * Listener 10, the request starts with u32 operation:
 *   open  0x202  +4 path[256], +260 flags (Linux O_*)     reply +4 fd or -1
 *   creat 0x206  +4 path[256], +260 mode                  reply +4 fd or -1
 *   read  0x207  +4 fd, +8 count                          reply +4 data, +20004 count or -1
 *   write 0x208  +4 fd, +8 data, +20008 count             reply +4 count or -1
 *   close 0x209  +4 fd                                    reply +4 0 or -1
 *   lseek 0x20a  +4 fd, +8 offset, +12 whence             reply +4 offset or -1
 *   unlink 0x20c, mkdir 0x210 (+260 mode), remove 0x213:  +4 path, reply +4 0 or -1
 *   rename 0x217 +4 old[256], +260 new[256]               reply +4 0 or -1
 *   fsync 0x216  +4 fd                                    reply +4 0 or -1
 *   errno 0x21c  (asked after a failure)                  reply +4 the last errno
 * and the reply always starts with the operation echoed back.
 *
 * Listener 28672: u32 operation, +4 name[256], +0x104 offset (or the new name
 * for a rename), +0x108 length, +0x10c keep a backup, +0x110 data. The operation
 * is base * 4 + kind: kind 0 read, 1 write, 2 delete, 3 rename; 12 asks the
 * version (2). Reply: +0 operation, +4 0 or errno, +8 bytes, +12 data (read).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <linux/tee.h>

#define SUPP_DEV "/dev/teepriv0"

#define FS_LISTENER 10
#define FS_BUF 0x5000 /* what qseecomd registers; a read can fill 20000 bytes */
#define GPFS_LISTENER 28672
#define GPFS_BUF 0x7e000
#define LOG_BUF 0x1000

#define NAME_MAX_TZ 256

static const char *root = "/var/lib/qseefs";
static int verbose = 1;

/* Logging keeps errno: the failures it reports are answered after it. */
static void __attribute__ ((format (printf, 1, 2)))
logf_ (const char *fmt, ...)
{
	int e = errno;
	va_list ap;

	if (verbose) {
		va_start (ap, fmt);
		vprintf (fmt, ap);
		va_end (ap);
		fflush (stdout);
	}
	errno = e;
}

static uint32_t
rd32 (const uint8_t *b, size_t off)
{
	uint32_t v;

	memcpy (&v, b + off, 4);
	return v;
}

static void
wr32 (uint8_t *b, size_t off, uint32_t v)
{
	memcpy (b + off, &v, 4);
}

/* ROOT + the application's path. 0 on success, -1 for a path not to serve. */
static int
map_path (char *out, size_t len, uint8_t *b, size_t off)
{
	char *p = (char *) b + off;
	const char *c;

	p[NAME_MAX_TZ - 1] = 0;
	for (c = p; (c = strstr (c, "..")); c += 2)
		if ((c == p || c[-1] == '/') && (c[2] == 0 || c[2] == '/'))
			return -1;
	if (snprintf (out, len, "%s%s%s", root, *p == '/' ? "" : "/", p) >= (int) len)
		return -1;
	return 0;
}

/* mkdir -p of everything before the last component. */
static void
make_parents (const char *path)
{
	char tmp[PATH_MAX];
	char *s;

	snprintf (tmp, sizeof tmp, "%s", path);
	for (s = tmp + 1; (s = strchr (s, '/')); s++) {
		*s = 0;
		mkdir (tmp, 0700);
		*s = '/';
	}
}

/* Listener 10 */

#define FS_OPEN 0x202
#define FS_CREAT 0x206
#define FS_READ 0x207
#define FS_WRITE 0x208
#define FS_CLOSE 0x209
#define FS_LSEEK 0x20a
#define FS_UNLINK 0x20c
#define FS_MKDIR 0x210
#define FS_REMOVE 0x213
#define FS_FSYNC 0x216
#define FS_RENAME 0x217
#define FS_GETERR 0x21c

#define FS_DATA_MAX 20000

static int fs_errno;

/* Only the descriptors this service opened may be used. */
#define MAX_FD 256
static char *fd_name[MAX_FD];

static int
fd_ok (int fd)
{
	return fd >= 0 && fd < MAX_FD && fd_name[fd];
}

static int
fs_reply (uint8_t *b, uint32_t op, int32_t ret)
{
	if (ret < 0)
		fs_errno = errno;
	wr32 (b, 0, op);
	wr32 (b, 4, (uint32_t) ret);
	return 0;
}

static int
fs_serve (uint8_t *b)
{
	uint32_t op = rd32 (b, 0);
	char path[PATH_MAX], path2[PATH_MAX];
	int fd, ret;
	uint32_t n;
	ssize_t got;

	switch (op) {
	case FS_OPEN:
	case FS_CREAT: {
		uint32_t arg = rd32 (b, 260);
		int flags;

		if (map_path (path, sizeof path, b, 4)) {
			errno = EACCES;
			return fs_reply (b, op, -1);
		}
		if (op == FS_CREAT)
			flags = O_WRONLY | O_CREAT | O_TRUNC;
		else
			flags = arg & (O_ACCMODE | O_CREAT | O_EXCL | O_TRUNC | O_APPEND);
		if (flags & O_CREAT)
			make_parents (path);
		fd = open (path, flags | O_CLOEXEC, 0600);
		if (fd >= MAX_FD) {
			close (fd);
			fd = -1;
			errno = EMFILE;
		}
		logf_ ("  fs %s %s 0x%x -> %d%s%s\n", op == FS_OPEN ? "open" : "creat", path, arg,
		       fd, fd < 0 ? " " : "", fd < 0 ? strerror (errno) : "");
		if (fd >= 0)
			fd_name[fd] = strdup (path);
		return fs_reply (b, op, fd);
	}
	case FS_READ:
		fd = (int32_t) rd32 (b, 4);
		n = rd32 (b, 8);
		if (n > FS_DATA_MAX)
			n = FS_DATA_MAX;
		if (!fd_ok (fd)) {
			errno = EBADF;
			got = -1;
		} else {
			got = read (fd, b + 4, n);
		}
		if (got < 0)
			fs_errno = errno;
		logf_ ("  fs read %d (%s) %u -> %zd\n", fd, fd_ok (fd) ? fd_name[fd] : "?", n, got);
		wr32 (b, 0, op);
		wr32 (b, 20004, (uint32_t) got);
		return 0;
	case FS_WRITE:
		fd = (int32_t) rd32 (b, 4);
		n = rd32 (b, 20008);
		if (n > FS_DATA_MAX)
			n = FS_DATA_MAX;
		if (!fd_ok (fd)) {
			errno = EBADF;
			got = -1;
		} else {
			got = write (fd, b + 8, n);
		}
		logf_ ("  fs write %d (%s) %u -> %zd\n", fd, fd_ok (fd) ? fd_name[fd] : "?", n, got);
		return fs_reply (b, op, (int32_t) got);
	case FS_CLOSE:
		fd = (int32_t) rd32 (b, 4);
		if (!fd_ok (fd)) {
			errno = EBADF;
			return fs_reply (b, op, -1);
		}
		logf_ ("  fs close %d (%s)\n", fd, fd_name[fd]);
		free (fd_name[fd]);
		fd_name[fd] = NULL;
		return fs_reply (b, op, close (fd));
	case FS_LSEEK:
		fd = (int32_t) rd32 (b, 4);
		if (!fd_ok (fd)) {
			errno = EBADF;
			return fs_reply (b, op, -1);
		}
		ret = (int) lseek (fd, (int32_t) rd32 (b, 8), (int) rd32 (b, 12));
		logf_ ("  fs lseek %d %d %u -> %d\n", fd, (int32_t) rd32 (b, 8), rd32 (b, 12), ret);
		return fs_reply (b, op, ret);
	case FS_FSYNC:
		fd = (int32_t) rd32 (b, 4);
		if (!fd_ok (fd)) {
			errno = EBADF;
			return fs_reply (b, op, -1);
		}
		return fs_reply (b, op, fsync (fd));
	case FS_UNLINK:
	case FS_REMOVE:
	case FS_MKDIR:
		if (map_path (path, sizeof path, b, 4)) {
			errno = EACCES;
			return fs_reply (b, op, -1);
		}
		if (op == FS_MKDIR) {
			make_parents (path);
			ret = mkdir (path, 0700);
			if (ret && errno == EEXIST)
				ret = 0;
		} else {
			ret = op == FS_REMOVE ? remove (path) : unlink (path);
		}
		logf_ ("  fs %s %s -> %d\n", op == FS_MKDIR ? "mkdir" : "unlink", path, ret);
		return fs_reply (b, op, ret);
	case FS_RENAME:
		if (map_path (path, sizeof path, b, 4) || map_path (path2, sizeof path2, b, 260)) {
			errno = EACCES;
			return fs_reply (b, op, -1);
		}
		make_parents (path2);
		ret = rename (path, path2);
		logf_ ("  fs rename %s %s -> %d\n", path, path2, ret);
		return fs_reply (b, op, ret);
	case FS_GETERR:
		logf_ ("  fs errno -> %d\n", fs_errno);
		wr32 (b, 0, op);
		wr32 (b, 4, (uint32_t) fs_errno);
		return 0;
	default:
		logf_ ("  fs op 0x%x not served\n", op);
		return -1;
	}
}

/* Listener 28672 */

#define GP_NAME 4
#define GP_OFFSET 0x104
#define GP_NAME2 0x104
#define GP_LENGTH 0x108
#define GP_BACKUP 0x10c
#define GP_DATA 0x110
#define GP_RSP_DATA 12
#define GP_DATA_MAX (GPFS_BUF - GP_DATA)

static void
gp_reply (uint8_t *b, uint32_t op, int err, uint32_t count)
{
	wr32 (b, 0, op);
	wr32 (b, 4, (uint32_t) err);
	wr32 (b, 8, count);
}

static void
copy_file (const char *from, const char *to)
{
	char buf[8192];
	int in = open (from, O_RDONLY | O_CLOEXEC), out;
	ssize_t n;

	if (in < 0)
		return;
	out = open (to, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (out >= 0) {
		while ((n = read (in, buf, sizeof buf)) > 0)
			if (write (out, buf, n) != n)
				break;
		fsync (out);
		close (out);
	}
	close (in);
}

static int
gpfs_serve (uint8_t *b)
{
	uint32_t op = rd32 (b, 0), len;
	char path[PATH_MAX], path2[PATH_MAX + 8];
	int32_t off;
	ssize_t n;
	int fd;

	if (op == 12) {
		logf_ ("  gp version -> 2\n");
		gp_reply (b, op, 2, 0);
		return 0;
	}
	if (op > 12)
		return -1;
	if (map_path (path, sizeof path, b, GP_NAME)) {
		gp_reply (b, op, EACCES, 0);
		return 0;
	}
	off = (int32_t) rd32 (b, GP_OFFSET);
	len = rd32 (b, GP_LENGTH);

	switch (op % 4) {
	case 0:
		if (len > GPFS_BUF - GP_RSP_DATA)
			len = GPFS_BUF - GP_RSP_DATA;
		fd = open (path, O_RDONLY | O_CLOEXEC);
		n = fd < 0 ? -1 : pread (fd, b + GP_RSP_DATA, len, off);
		logf_ ("  gp read %s %d %u -> %zd%s%s\n", path, off, len, n, n < 0 ? " " : "",
		       n < 0 ? strerror (errno) : "");
		gp_reply (b, op, n < 0 ? errno : 0, n < 0 ? 0 : (uint32_t) n);
		if (fd >= 0)
			close (fd);
		return 0;
	case 1:
		if (len > GP_DATA_MAX)
			len = GP_DATA_MAX;
		make_parents (path);
		if (rd32 (b, GP_BACKUP)) {
			snprintf (path2, sizeof path2, "%s.bak", path);
			copy_file (path, path2);
		}
		fd = open (path, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
		n = fd < 0 ? -1 : pwrite (fd, b + GP_DATA, len, off);
		/* An object written from the start is the whole object. */
		if (n >= 0 && off == 0 && ftruncate (fd, n))
			n = -1;
		if (n >= 0 && fsync (fd))
			n = -1;
		logf_ ("  gp write %s %d %u%s -> %zd%s%s\n", path, off, len,
		       rd32 (b, GP_BACKUP) ? " (backup)" : "", n, n < 0 ? " " : "",
		       n < 0 ? strerror (errno) : "");
		gp_reply (b, op, n < 0 ? errno : 0, n < 0 ? 0 : (uint32_t) n);
		if (fd >= 0)
			close (fd);
		return 0;
	case 2:
		n = unlink (path);
		logf_ ("  gp delete %s -> %zd\n", path, n);
		gp_reply (b, op, n ? errno : 0, 0);
		return 0;
	default:
		if (map_path (path2, sizeof path2, b, GP_NAME2)) {
			gp_reply (b, op, EACCES, 0);
			return 0;
		}
		make_parents (path2);
		n = rename (path, path2);
		logf_ ("  gp rename %s %s -> %zd\n", path, path2, n);
		gp_reply (b, op, n ? errno : 0, 0);
		return 0;
	}
}

static int
log_only (uint8_t *b)
{
	logf_ ("  request:");
	for (int i = 0; i < 64; i++)
		logf_ (" %02x", b[i]);
	logf_ ("\n");
	return -1;
}

/* The supplicant */

struct listener {
	uint32_t id;
	size_t size;
	int (*serve) (uint8_t *b);
	uint8_t *va;
};

static int
reg (int fd, struct listener *l)
{
	struct tee_ioctl_shm_alloc_data a = { .size = l->size };
	struct {
		struct tee_ioctl_open_session_arg arg;
		struct tee_ioctl_param params[2];
	} s = { 0 };
	struct tee_ioctl_buf_data bd = { .buf_ptr = (uintptr_t) &s, .buf_len = sizeof s };
	int shm_fd = ioctl (fd, TEE_IOC_SHM_ALLOC, &a);

	if (shm_fd < 0) {
		fprintf (stderr, "SHM_ALLOC(%zu): %s\n", l->size, strerror (errno));
		return -1;
	}
	l->va = mmap (NULL, a.size, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
	close (shm_fd);
	if (l->va == MAP_FAILED) {
		fprintf (stderr, "mmap: %s\n", strerror (errno));
		return -1;
	}
	s.arg.num_params = 2;
	s.params[0].attr = TEE_IOCTL_PARAM_ATTR_TYPE_VALUE_INPUT;
	s.params[0].a = l->id;
	s.params[1].attr = TEE_IOCTL_PARAM_ATTR_TYPE_MEMREF_INOUT;
	s.params[1].b = l->size;
	s.params[1].c = a.id;
	if (ioctl (fd, TEE_IOC_OPEN_SESSION, &bd)) {
		fprintf (stderr, "register listener %u: %s\n", l->id, strerror (errno));
		return -1;
	}
	printf ("listener %u registered\n", l->id);
	fflush (stdout);
	return 0;
}

int
main (int argc, char **argv)
{
	struct listener ls[16] = {
		{ FS_LISTENER, FS_BUF, fs_serve, NULL },
		{ GPFS_LISTENER, GPFS_BUF, gpfs_serve, NULL },
	};
	int nls = 2, fd, opt;

	while ((opt = getopt (argc, argv, "r:ql:")) != -1) {
		switch (opt) {
		case 'r':
			root = optarg;
			break;
		case 'q':
			verbose = 0;
			break;
		case 'l':
			if (nls < (int) (sizeof ls / sizeof ls[0]))
				ls[nls++] = (struct listener) { strtoul (optarg, NULL, 0), LOG_BUF,
								log_only, NULL };
			break;
		default:
			fprintf (stderr, "usage: %s [-r ROOT] [-q] [-l ID]...\n", argv[0]);
			return 2;
		}
	}
	umask (077);
	if (mkdir (root, 0700) && errno != EEXIST) {
		fprintf (stderr, "mkdir %s: %s\n", root, strerror (errno));
		return 1;
	}
	fd = open (SUPP_DEV, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		fprintf (stderr, "open %s: %s\n", SUPP_DEV, strerror (errno));
		return 1;
	}
	for (int i = 0; i < nls; i++)
		if (reg (fd, &ls[i]) && i < 2)
			return 1;

	for (;;) {
		struct {
			struct tee_iocl_supp_recv_arg arg;
			struct tee_ioctl_param params[2];
		} r = { .arg.num_params = 2 };
		struct {
			struct tee_iocl_supp_send_arg arg;
			struct tee_ioctl_param params[1];
		} s = { .arg.num_params = 1 };
		struct tee_ioctl_buf_data bd = { .buf_ptr = (uintptr_t) &r, .buf_len = sizeof r };
		struct listener *l = NULL;
		int ret = -1;

		if (ioctl (fd, TEE_IOC_SUPPL_RECV, &bd)) {
			if (errno == EINTR)
				continue;
			fprintf (stderr, "SUPPL_RECV: %s\n", strerror (errno));
			return 1;
		}
		for (int i = 0; i < nls; i++)
			if (ls[i].va && ls[i].id == r.arg.func)
				l = &ls[i];
		logf_ ("listener %u\n", r.arg.func);
		if (l)
			ret = l->serve (l->va);

		/* Echo the request's generation back, or the driver calls the answer stale. */
		s.arg.ret = ret ? 1 : 0;
		s.params[0].attr = TEE_IOCTL_PARAM_ATTR_TYPE_VALUE_OUTPUT;
		s.params[0].a = r.params[0].a;
		bd.buf_ptr = (uintptr_t) &s;
		bd.buf_len = sizeof s;
		if (ioctl (fd, TEE_IOC_SUPPL_SEND, &bd))
			fprintf (stderr, "SUPPL_SEND: %s\n", strerror (errno));
	}
}
