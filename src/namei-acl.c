// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * namei-acl - follow a pathname to its terminal point, like namei(1), and show
 * the POSIX ACLs of every component. Works on local filesystems and on NFSv3
 * mounts, where the Linux client fetches ACLs over the NFSACL side protocol
 * and exposes them as system.posix_acl_* xattrs.
 *
 * Copyright (C) 2026 namei-acl contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the Free
 * Software Foundation; either version 2 of the License, or (at your option)
 * any later version. See the file LICENSE for details.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <locale.h>
#include <grp.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <wchar.h>

#define NAMEI_ACL_VERSION "0.3.1"
#define MAX_SYMLINKS 40
#define XATTR_MAX 65536		/* XATTR_SIZE_MAX: largest value the kernel returns */
#define LINK_MAX_LEN (1 << 20)	/* give up on symlink targets beyond this */

/* Wire format of system.posix_acl_* (linux/posix_acl_xattr.h): little-endian
 * u32 version, then 8-byte entries {u16 tag, u16 perm, u32 id}. */
#define ACL_XATTR_ACCESS "system.posix_acl_access"
#define ACL_XATTR_DEFAULT "system.posix_acl_default"
#define ACL_XATTR_VERSION 2u
#define TAG_USER_OBJ 0x01
#define TAG_USER 0x02
#define TAG_GROUP_OBJ 0x04
#define TAG_GROUP 0x08
#define TAG_MASK 0x10
#define TAG_OTHER 0x20

struct acl_entry {
	uint16_t tag, perm;
	uint32_t id;
};

struct acl {
	size_t n;
	struct acl_entry *e;
	int err; /* errno from reading; 0 when present or absent */
};

struct mnt {
	long id;
	dev_t dev;
	char *dir, *fstype, *source;
	char *mntopts, *opts; /* per-mount and superblock options */
};

/* Display strings (name, owner, group, ctx) are already escaped by safe();
 * link is the raw target, needed to continue the walk. */
struct node {
	int level;
	int err; /* lookup errno; node is an error line when set */
	char *name, *link, *owner, *group, *ctx;
	struct stat st;
	struct acl acc, def;
	const struct mnt *fs;
	int fs_changed, mountpoint;
	int through; /* the walk continues past this component */
};

struct walk {
	struct node *v;
	size_t n, cap;
	int nlinks;
	const struct mnt *prev_fs;
	int started;
};

static struct {
	int nofollow, modes, owners, vertical, mountpoints, context; /* namei(1) */
	int access_only, default_only, numeric, compact, fslabel;
} opt;

/* -u: the user whose access is checked, with the groups NSS lists. */
static struct {
	int on;
	uid_t uid;
	char *name; /* escaped by safe() */
	gid_t *groups;
	int ngroups;
} who;

/* Owner/group column widths; like namei they only grow across pathnames. */
static int uw, gw;

/* Mount entries are allocated one by one and never freed, so node->fs stays
 * valid when the table is reloaded. */
static struct mnt **mnts;
static size_t nmnts, mcap;

static unsigned char xbuf[XATTR_MAX];

static void *xmalloc(size_t n)
{
	void *p = malloc(n ? n : 1);
	if (!p) {
		perror("namei-acl");
		exit(EXIT_FAILURE);
	}
	return p;
}

static void *xrealloc(void *p, size_t n)
{
	p = realloc(p, n ? n : 1);
	if (!p) {
		perror("namei-acl");
		exit(EXIT_FAILURE);
	}
	return p;
}

static char *xstrdup(const char *s)
{
	char *d = strdup(s);
	if (!d) {
		perror("namei-acl");
		exit(EXIT_FAILURE);
	}
	return d;
}

/* ---- safe output --------------------------------------------------------- */

/* Length of the printable UTF-8 character at p, or 0 when it must be escaped:
 * C0/C1 controls, DEL, backslash, malformed or overlong sequences, surrogates,
 * and the line/paragraph separators and bidi overrides that can disguise
 * where a name ends. */
static size_t printable_len(const unsigned char *p)
{
	unsigned c = p[0];
	if (c < 0x80)
		return c >= 0x20 && c != 0x7f && c != '\\';

	size_t len;
	uint32_t cp, min;
	if (c >= 0xc2 && c <= 0xdf)
		len = 2, cp = c & 0x1f, min = 0x80;
	else if (c >= 0xe0 && c <= 0xef)
		len = 3, cp = c & 0x0f, min = 0x800;
	else if (c >= 0xf0 && c <= 0xf4)
		len = 4, cp = c & 0x07, min = 0x10000;
	else
		return 0;
	for (size_t i = 1; i < len; i++) {
		if ((p[i] & 0xc0) != 0x80) /* also stops at the terminating NUL */
			return 0;
		cp = cp << 6 | (p[i] & 0x3f);
	}
	if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff) || cp <= 0x9f ||
	    cp == 0x2028 || cp == 0x2029 || (cp >= 0x202a && cp <= 0x202e) ||
	    (cp >= 0x2066 && cp <= 0x2069))
		return 0;
	return len;
}

/* Copy of s that is safe to print: everything printable_len() rejects is
 * written as \xHH (a backslash as \\), so file names, link targets, user
 * names and labels cannot send terminal escapes or forge output lines. */
static char *safe(const char *s)
{
	char *out = xmalloc(4 * strlen(s) + 1), *d = out;
	const unsigned char *p = (const unsigned char *)s;
	while (*p) {
		size_t len = printable_len(p);
		if (len) {
			memcpy(d, p, len);
			d += len;
			p += len;
		} else if (*p == '\\') {
			*d++ = '\\';
			*d++ = '\\';
			p++;
		} else {
			d += sprintf(d, "\\x%02x", *p++);
		}
	}
	*d = '\0';
	return out;
}

/* ---- mount table -------------------------------------------------------- */

/* mountinfo escapes space, tab, newline and backslash as \ooo. */
static void unescape(char *s)
{
	char *d = s;
	while (*s) {
		if (s[0] == '\\' && s[1] >= '0' && s[1] <= '3' && s[2] >= '0' && s[2] <= '7' &&
		    s[3] >= '0' && s[3] <= '7') {
			*d++ = (char)((s[1] - '0') * 64 + (s[2] - '0') * 8 + (s[3] - '0'));
			s += 4;
		} else {
			*d++ = *s++;
		}
	}
	*d = '\0';
}

static int have_mount(long id)
{
	for (size_t i = 0; i < nmnts; i++)
		if (mnts[i]->id == id)
			return 1;
	return 0;
}

/* Add mounts not yet known (by mount ID); called again when a lookup misses,
 * since autofs and NFS submounts can appear during the walk. */
static void load_mounts(void)
{
	const char *path = getenv("NAMEI_ACL_MOUNTINFO");
	if (!path || !*path)
		path = "/proc/self/mountinfo";
	FILE *fp = fopen(path, "r");
	if (!fp)
		return;

	char *line = NULL;
	size_t cap = 0;
	while (getline(&line, &cap, fp) > 0) {
		line[strcspn(line, "\n")] = '\0';
		char *sep = strstr(line, " - ");
		if (!sep)
			continue;
		*sep = '\0';

		/* id parent maj:min root mountpoint mntopts ... - fstype source superopts */
		char *field[6], *save = NULL, *end;
		int i = 0;
		for (char *t = strtok_r(line, " ", &save); t && i < 6; t = strtok_r(NULL, " ", &save))
			field[i++] = t;
		unsigned maj, min;
		if (i < 5 || sscanf(field[2], "%u:%u", &maj, &min) != 2)
			continue;
		long id = strtol(field[0], &end, 10);
		if (*end || have_mount(id))
			continue;

		save = NULL;
		char *fstype = strtok_r(sep + 3, " ", &save);
		char *source = strtok_r(NULL, " ", &save);
		char *opts = strtok_r(NULL, " ", &save);
		if (!fstype)
			continue;

		if (nmnts == mcap) {
			mcap = mcap ? mcap * 2 : 64;
			mnts = xrealloc(mnts, mcap * sizeof *mnts);
		}
		struct mnt *m = xmalloc(sizeof *m);
		m->id = id;
		m->dev = makedev(maj, min);
		m->dir = xstrdup(field[4]);
		m->fstype = xstrdup(fstype);
		m->source = xstrdup(source ? source : "none");
		m->opts = xstrdup(opts ? opts : "");
		m->mntopts = xstrdup(i > 5 ? field[5] : "");
		unescape(m->dir);
		unescape(m->source);
		mnts[nmnts++] = m;
	}
	free(line);
	fclose(fp);
}

/* Deepest mount of dev whose mountpoint contains path; the last listed wins
 * when mounts are stacked on one directory. */
static const struct mnt *lookup_mount(dev_t dev, const char *path)
{
	const struct mnt *best = NULL;
	size_t bestlen = 0;
	for (size_t i = 0; i < nmnts; i++) {
		const struct mnt *m = mnts[i];
		if (m->dev != dev)
			continue;
		size_t len = strlen(m->dir);
		int inside = strncmp(path, m->dir, len) == 0 &&
			     (len == 1 || path[len] == '/' || path[len] == '\0');
		if (inside && len >= bestlen) {
			best = m;
			bestlen = len;
		}
	}
	return best;
}

/* Devices still unknown after a reload; btrfs subvolumes and overlayfs
 * files have st_dev values mountinfo never lists, so retrying is futile. */
static dev_t *missed;
static size_t nmissed;

static const struct mnt *find_mount(dev_t dev, const char *path)
{
	const struct mnt *m = lookup_mount(dev, path);
	if (m)
		return m;
	for (size_t i = 0; i < nmissed; i++)
		if (missed[i] == dev)
			return NULL;
	load_mounts();
	m = lookup_mount(dev, path);
	if (!m) {
		missed = xrealloc(missed, (nmissed + 1) * sizeof *missed);
		missed[nmissed++] = dev;
	}
	return m;
}

static int is_mountpoint(const char *path)
{
	for (size_t i = 0; i < nmnts; i++)
		if (strcmp(mnts[i]->dir, path) == 0)
			return 1;
	return 0;
}

static int is_nfs(const struct mnt *m)
{
	return m && (strcmp(m->fstype, "nfs") == 0 || strcmp(m->fstype, "nfs4") == 0);
}

/* Value of "key=" in a comma-separated option list, or the key itself for a
 * bare flag; NULL when absent. Returns length via *len. */
static const char *mount_opt(const char *opts, const char *key, size_t *len)
{
	size_t klen = strlen(key);
	for (const char *p = opts; *p;) {
		size_t tlen = strcspn(p, ",");
		if (tlen >= klen && strncmp(p, key, klen) == 0 &&
		    (key[klen - 1] == '=' || tlen == klen)) {
			*len = tlen - (key[klen - 1] == '=' ? klen : 0);
			return key[klen - 1] == '=' ? p + klen : p;
		}
		p += tlen;
		if (*p == ',')
			p++;
	}
	return NULL;
}

static int nfs_version(const struct mnt *m)
{
	size_t len;
	const char *v = mount_opt(m->opts, "vers=", &len);
	if (v)
		return atoi(v);
	return strcmp(m->fstype, "nfs4") == 0 ? 4 : 0;
}

static int nfs_noacl(const struct mnt *m)
{
	size_t len;
	return mount_opt(m->opts, "noacl", &len) != NULL;
}

/* ---- ACLs ---------------------------------------------------------------- */

static uint32_t le32(const unsigned char *p)
{
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint16_t le16(const unsigned char *p)
{
	return (uint16_t)(p[0] | p[1] << 8);
}

/* One read into a buffer of the kernel's maximum value size. There is no
 * size probe, so a value that changes size between calls cannot loop. */
static void read_acl(const char *path, const char *xname, struct acl *a)
{
	ssize_t len = getxattr(path, xname, xbuf, sizeof xbuf);
	if (len < 0) {
		if (errno != ENODATA)
			a->err = errno;
		return;
	}
	if (len < 4 || (len - 4) % 8 != 0 || le32(xbuf) != ACL_XATTR_VERSION) {
		a->err = EBADMSG;
		return;
	}
	a->n = (size_t)(len - 4) / 8;
	a->e = xmalloc(a->n * sizeof *a->e);
	for (size_t i = 0; i < a->n; i++) {
		const unsigned char *p = xbuf + 4 + i * 8;
		a->e[i] = (struct acl_entry){le16(p), le16(p + 2), le32(p + 4)};
	}
}

/* A minimal ACL (owner/group/other only) just mirrors the mode bits. */
static int acl_extended(const struct acl *a)
{
	for (size_t i = 0; i < a->n; i++)
		if (a->e[i].tag & (TAG_USER | TAG_GROUP | TAG_MASK))
			return 1;
	return 0;
}

static void perm_str(unsigned perm, char out[4])
{
	out[0] = perm & 4 ? 'r' : '-';
	out[1] = perm & 2 ? 'w' : '-';
	out[2] = perm & 1 ? 'x' : '-';
	out[3] = '\0';
}

/* Display columns of a safe()-escaped string as wcswidth() measures it in
 * the current locale: wide CJK characters count two columns. -1 when the
 * string does not convert or a character has no width there. */
static int wcs_width(const char *s)
{
	size_t n = mbstowcs(NULL, s, 0);
	if (n == (size_t)-1)
		return -1;
	wchar_t small[64], *wc = n < 64 ? small : xmalloc((n + 1) * sizeof *wc);
	mbstowcs(wc, s, n + 1);
	int w = wcswidth(wc, n);
	if (wc != small)
		free(wc);
	return w;
}

static int width(const char *s)
{
	int w = wcs_width(s);
	return w < 0 ? (int)strlen(s) : w;
}

static void print_padded(const char *s, int w)
{
	fputs(s, stdout);
	for (int i = width(s); i < w; i++)
		putchar(' ');
}

/* User and group names come from NSS (LDAP, AD) and are escaped too.
 * numeric is -N, which applies to ACL entries only, not the owner column. */
static char *user_name(uid_t uid, int numeric)
{
	char buf[32];
	struct passwd *pw = numeric ? NULL : getpwuid(uid);
	if (pw)
		return safe(pw->pw_name);
	snprintf(buf, sizeof buf, "%u", (unsigned)uid);
	return xstrdup(buf);
}

static char *group_name(gid_t gid, int numeric)
{
	char buf[32];
	struct group *gr = numeric ? NULL : getgrgid(gid);
	if (gr)
		return safe(gr->gr_name);
	snprintf(buf, sizeof buf, "%u", (unsigned)gid);
	return xstrdup(buf);
}

/* Owner column entry, like namei (util-linux idcache): a name that does not
 * convert in this locale, or holds a character without a display width, is
 * shown as its numeric ID. */
static char *column_name(char *name, unsigned id)
{
	if (wcs_width(name) > 0)
		return name;
	free(name);
	char buf[32];
	snprintf(buf, sizeof buf, "%u", id);
	return xstrdup(buf);
}

static void print_acl(const struct acl *a, const char *prefix, int col)
{
	uint16_t mask = 7;
	int has_mask = 0;
	for (size_t i = 0; i < a->n; i++)
		if (a->e[i].tag == TAG_MASK) {
			mask = a->e[i].perm;
			has_mask = 1;
		}

	for (size_t i = 0; i < a->n; i++) {
		const struct acl_entry *e = &a->e[i];
		char perm[4], eff[4];
		char *who = NULL;
		const char *kind;
		switch (e->tag) {
		case TAG_USER_OBJ: kind = "user"; break;
		case TAG_USER: kind = "user"; who = user_name(e->id, opt.numeric); break;
		case TAG_GROUP_OBJ: kind = "group"; break;
		case TAG_GROUP: kind = "group"; who = group_name(e->id, opt.numeric); break;
		case TAG_MASK: kind = "mask"; break;
		case TAG_OTHER: kind = "other"; break;
		default: kind = "unknown"; break;
		}
		perm_str(e->perm, perm);
		/* Printed in pieces: names of any length stay whole. */
		int len = printf("%*s%s%s:%s:%s", col, "", prefix, kind, who ? who : "", perm) - col;
		free(who);

		int masked = has_mask && (e->tag & (TAG_USER | TAG_GROUP_OBJ | TAG_GROUP)) &&
			     (e->perm & ~mask & 7);
		if (masked) {
			perm_str(e->perm & mask, eff);
			printf("%*s #effective:%s", len < 28 ? 28 - len : 0, "", eff);
		}
		putchar('\n');
	}
}

/* EOPNOTSUPP means "no ACLs here" on a local filesystem, but on NFS it means
 * the server's ACLs are hidden from us. */
static int acl_failed(const struct node *n, const struct acl *a)
{
	return a->err && (a->err != EOPNOTSUPP || is_nfs(n->fs));
}

/* An ACL that could not be read is marked '?', never shown as "no ACL". */
static int acl_unknown(const struct node *n)
{
	return acl_failed(n, &n->acc) || acl_failed(n, &n->def);
}

/* Mounts whose NFS note was already printed for the current pathname. */
struct noted {
	const struct mnt **v;
	size_t n;
};

static int first_note(struct noted *seen, const struct mnt *m)
{
	for (size_t i = 0; i < seen->n; i++)
		if (seen->v[i] == m)
			return 0;
	seen->v = xrealloc(seen->v, (seen->n + 1) * sizeof *seen->v);
	seen->v[seen->n++] = m;
	return 1;
}

/* Explain an unreadable ACL. The NFS note appears at the first component on
 * each mount whose ACL read fails, however the walk entered that mount. */
static void print_acl_error(const struct node *n, int err, const char *what, int col,
			    struct noted *seen)
{
	if (err != EOPNOTSUPP) {
		printf("%*s# %s ACL: %s\n", col, "", what, strerror(err));
		return;
	}
	if (!is_nfs(n->fs) || !first_note(seen, n->fs))
		return;
	int vers = nfs_version(n->fs);
	if (vers >= 4)
		printf("%*s# NFSv%d: POSIX ACLs unavailable; NFSv4 ACLs need nfs4_getfacl\n",
		       col, "", vers);
	else if (nfs_noacl(n->fs))
		printf("%*s# ACLs hidden: mounted with noacl\n", col, "");
	else
		printf("%*s# ACLs unavailable: server does not support NFSACL\n", col, "");
}

/* ---- path walk ----------------------------------------------------------- */

static void mode_str(mode_t m, char out[11])
{
	out[0] = S_ISDIR(m) ? 'd' : S_ISLNK(m) ? 'l' : S_ISCHR(m) ? 'c' : S_ISBLK(m) ? 'b'
		: S_ISFIFO(m) ? 'p' : S_ISSOCK(m) ? 's' : '-';
	out[1] = m & S_IRUSR ? 'r' : '-';
	out[2] = m & S_IWUSR ? 'w' : '-';
	out[3] = m & S_ISUID ? (m & S_IXUSR ? 's' : 'S') : (m & S_IXUSR ? 'x' : '-');
	out[4] = m & S_IRGRP ? 'r' : '-';
	out[5] = m & S_IWGRP ? 'w' : '-';
	out[6] = m & S_ISGID ? (m & S_IXGRP ? 's' : 'S') : (m & S_IXGRP ? 'x' : '-');
	out[7] = m & S_IROTH ? 'r' : '-';
	out[8] = m & S_IWOTH ? 'w' : '-';
	out[9] = m & S_ISVTX ? (m & S_IXOTH ? 't' : 'T') : (m & S_IXOTH ? 'x' : '-');
	out[10] = '\0';
}

static struct node *push(struct walk *w, const char *name, int level)
{
	if (w->n == w->cap) {
		w->cap = w->cap ? w->cap * 2 : 16;
		w->v = xrealloc(w->v, w->cap * sizeof *w->v);
	}
	struct node *n = &w->v[w->n++];
	memset(n, 0, sizeof *n);
	n->name = safe(name);
	n->level = level;
	return n;
}

/* readlinkat(2) into a buffer that grows until the whole target fits. */
static char *read_link(int dirfd, const char *path)
{
	for (size_t size = 256; size <= LINK_MAX_LEN; size *= 2) {
		char *buf = xmalloc(size);
		ssize_t r = readlinkat(dirfd, path, buf, size);
		if (r >= 0 && (size_t)r < size) {
			buf[r] = '\0';
			return buf;
		}
		free(buf);
		if (r < 0)
			return NULL;
	}
	errno = ENAMETOOLONG;
	return NULL;
}

/* SELinux label, as getfilecon(3) reads it; NULL when unlabeled. */
static char *read_context(const char *path, int follow)
{
	ssize_t len = follow ? getxattr(path, "security.selinux", xbuf, sizeof xbuf - 1)
			     : lgetxattr(path, "security.selinux", xbuf, sizeof xbuf - 1);
	if (len <= 0)
		return NULL;
	xbuf[len] = '\0'; /* the label usually carries its own NUL */
	return safe((const char *)xbuf);
}

/*
 * Look up one component relative to dirfd and record it. Everything shown
 * for the node (metadata, ACLs, link target, mount) comes from one O_PATH
 * descriptor, so renaming files during the walk cannot mix two files into
 * one line, and the kernel resolves "." and ".." itself. Returns the
 * descriptor, or -1 with the error recorded in the node. through is set
 * when the walk continues past this component.
 */
static int visit(struct walk *w, int dirfd, const char *comp, int level, int through)
{
	struct node *n = push(w, comp, level);
	n->through = through;
	/* Like namei, which lstat()s each component, an unmounted autofs
	 * directory is mounted only when the walk goes through it: O_DIRECTORY
	 * triggers the automount, a plain O_PATH open does not. Mounts already
	 * in place are crossed either way. Symlinks and other files fail
	 * O_DIRECTORY with ENOTDIR and are opened as themselves. */
	int fd = -1;
	if (through)
		fd = openat(dirfd, comp, O_PATH | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC);
	if (!through || (fd < 0 && (errno == ENOTDIR || errno == ELOOP)))
		fd = openat(dirfd, comp, O_PATH | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0 || fstatat(fd, "", &n->st, AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW) < 0) {
		n->err = errno;
		if (fd >= 0)
			close(fd);
		return -1;
	}

	/* The kernel's own path for this descriptor locates its mount. */
	char self[32];
	snprintf(self, sizeof self, "/proc/self/fd/%d", fd);
	char *real = read_link(AT_FDCWD, self);
	n->fs = real ? find_mount(n->st.st_dev, real) : NULL;
	if (opt.mountpoints) /* like namei, only directories are marked */
		n->mountpoint = real && S_ISDIR(n->st.st_mode) && is_mountpoint(real);
	free(real);
	n->fs_changed = !w->started || n->fs != w->prev_fs;
	w->prev_fs = n->fs;
	w->started = 1;

	if (opt.owners) {
		n->owner = column_name(user_name(n->st.st_uid, 0), n->st.st_uid);
		n->group = column_name(group_name(n->st.st_gid, 0), n->st.st_gid);
		int o = width(n->owner), g = width(n->group);
		uw = o > uw ? o : uw;
		gw = g > gw ? g : gw;
	}

	if (S_ISLNK(n->st.st_mode)) {
		n->link = read_link(fd, "");
		if (!n->link) {
			n->err = errno;
			close(fd);
			return -1;
		}
		/* getxattr() cannot read a symlink through its descriptor; name it
		 * inside the pinned parent directory instead. */
		if (opt.context) {
			char *p = xmalloc(strlen(comp) + 32);
			sprintf(p, "/proc/self/fd/%d/%s", dirfd, comp);
			n->ctx = read_context(p, 0);
			free(p);
		}
		return fd;
	}
	/* /proc/self/fd/N leads to exactly the inode behind fd. */
	if (opt.context)
		n->ctx = read_context(self, 1);
	read_acl(self, ACL_XATTR_ACCESS, &n->acc);
	if (S_ISDIR(n->st.st_mode))
		read_acl(self, ACL_XATTR_DEFAULT, &n->def);
	return fd;
}

/*
 * Walk path from dirfd (from / when absolute), recording every component and
 * following symlinks into nested levels. through is set when the caller
 * continues past the result. Returns an O_PATH descriptor for what the path
 * resolves to, or -1 when it does not resolve.
 */
static int walk(struct walk *w, const char *path, int dirfd, int level, int through)
{
	if (!*path) { /* an empty symlink target, which the kernel rejects */
		push(w, "", level)->err = ENOENT;
		return -1;
	}
	int cur = path[0] == '/' ? visit(w, AT_FDCWD, "/", level, 1)
				 : fcntl(dirfd, F_DUPFD_CLOEXEC, 0);
	if (cur < 0)
		return -1;

	/* A trailing slash requires a directory, as in the kernel. */
	size_t len = strlen(path);
	int slash = len > 1 && path[len - 1] == '/';
	char *copy = xstrdup(path), *save = NULL;
	char *c = strtok_r(copy, "/", &save);
	while (c) {
		char *rest = strtok_r(NULL, "/", &save);
		int dir = rest || slash || through;
		int fd = visit(w, cur, c, level, dir), next = fd;
		if (fd < 0)
			goto fail;

		const struct node *n = &w->v[w->n - 1];
		if (S_ISLNK(n->st.st_mode) && opt.nofollow) {
			/* -n hides the target, but the kernel still resolves the
			 * link: the rest of the path continues where it leads, and
			 * a final link that dangles or loops fails, as in namei. */
			next = openat(cur, c, O_PATH | O_CLOEXEC | (dir ? O_DIRECTORY : 0));
			if (next < 0) {
				if (rest)
					push(w, rest, level)->err = errno;
				close(fd);
				goto fail;
			}
			close(fd);
		} else if (S_ISLNK(n->st.st_mode)) {
			if (++w->nlinks > MAX_SYMLINKS) {
				push(w, n->link, level + 1)->err = ELOOP;
				close(fd);
				goto fail;
			}
			/* n->link is its own allocation; it survives push(). */
			next = walk(w, n->link, cur, level + 1, dir);
			close(fd);
			if (next < 0)
				goto fail;
		}
		close(cur);
		cur = next;
		c = rest;
	}

	/* "file/" names a directory; like namei, fail without an extra line. */
	struct stat st;
	if (slash && (fstatat(cur, "", &st, AT_EMPTY_PATH) < 0 || !S_ISDIR(st.st_mode)))
		goto fail;
	free(copy);
	return cur;
fail:
	close(cur);
	free(copy);
	return -1;
}

static void print_mount(const struct mnt *m)
{
	char *fstype = safe(m->fstype), *source = safe(m->source);
	printf("  [%s %s", fstype, source);
	free(fstype);
	free(source);
	if (is_nfs(m)) {
		int vers = nfs_version(m);
		if (vers)
			printf(" vers=%d", vers);
		if (nfs_noacl(m))
			printf(" noacl");
	}
	printf("]");
}

static int has_acl(const struct node *n)
{
	return acl_extended(&n->acc) || n->def.n > 0;
}

static int in_groups(gid_t g)
{
	for (int i = 0; i < who.ngroups; i++)
		if (who.groups[i] == g)
			return 1;
	return 0;
}

static int read_only(const struct mnt *m)
{
	size_t len;
	return m && (mount_opt(m->mntopts, "ro", &len) || mount_opt(m->opts, "ro", &len));
}

/* Rights (rwx as 4|2|1) of the -u user on n, as the kernel grants them from
 * the mode bits and the POSIX access ACL (acl(5) "Access check algorithm"),
 * or -1 when they cannot be known here, with the reason in *why. Each right
 * is checked on its own, so a group class right counts when any matching
 * group entry grants it. */
static int user_rights(const struct node *n, const char **why)
{
	const struct stat *st = &n->st;
	if (who.uid == 0) {
		if (is_nfs(n->fs)) {
			*why = "the NFS server decides for root";
			return -1;
		}
		/* CAP_DAC_OVERRIDE: execute needs an x bit, except on directories. */
		return 6 | ((S_ISDIR(st->st_mode) || (st->st_mode & 0111)) ? 1 : 0);
	}
	if (acl_failed(n, &n->acc)) {
		*why = is_nfs(n->fs) && nfs_version(n->fs) >= 4 ? "NFSv4 ACLs apply; see nfs4_getfacl"
								 : "ACL unreadable";
		return -1;
	}
	if (st->st_uid == who.uid)
		return st->st_mode >> 6 & 7;
	const struct acl *a = &n->acc;
	if (!acl_extended(a))
		return (int)(in_groups(st->st_gid) ? st->st_mode >> 3 & 7 : st->st_mode & 7);

	unsigned mask = 7, got = 0;
	int matched = 0;
	for (size_t i = 0; i < a->n; i++)
		if (a->e[i].tag == TAG_MASK)
			mask = a->e[i].perm;
	for (size_t i = 0; i < a->n; i++)
		if (a->e[i].tag == TAG_USER && a->e[i].id == who.uid)
			return (int)(a->e[i].perm & mask & 7);
	for (size_t i = 0; i < a->n; i++) {
		const struct acl_entry *e = &a->e[i];
		if ((e->tag == TAG_GROUP_OBJ && in_groups(st->st_gid)) ||
		    (e->tag == TAG_GROUP && in_groups(e->id))) {
			matched = 1;
			got |= e->perm & mask;
		}
	}
	return (int)(matched ? got & 7 : st->st_mode & 7);
}

#define USER_BLOCKED 1
#define USER_UNKNOWN_NOTED 2

/* -u note for n: the first directory the walk goes through that the user
 * cannot search, and the user's rights on the file the path resolves to. */
static void print_user_note(const struct node *n, int col, int final, int *state)
{
	const char *why = "";
	if (!final) {
		if (!n->through || !S_ISDIR(n->st.st_mode) || (*state & USER_BLOCKED))
			return;
		int r = user_rights(n, &why);
		if (r < 0 && !(*state & USER_UNKNOWN_NOTED)) {
			printf("%*s# %s: search permission unknown (%s)\n", col, "", who.name, why);
			*state |= USER_UNKNOWN_NOTED;
		} else if (r >= 0 && !(r & 1)) {
			printf("%*s# %s: no search (x) permission\n", col, "", who.name);
			*state |= USER_BLOCKED;
		}
		return;
	}
	if (S_ISLNK(n->st.st_mode)) /* -n: the target is not walked */
		return;
	int r = user_rights(n, &why);
	if (r < 0) {
		printf("%*s# %s: access unknown (%s)\n", col, "", who.name, why);
		return;
	}
	int ro = (r & 2) && read_only(n->fs);
	char perm[4];
	perm_str((unsigned)(ro ? r & ~2 : r), perm);
	printf("%*s# %s: %s%s%s\n", col, "", who.name, perm, ro ? " (read-only filesystem)" : "",
	       *state & USER_BLOCKED ? " (path blocked above)" : "");
}

/* Layout follows namei(1): without -v each line is indented by nesting
 * level; with -v the columns align and only the name is indented. resolved
 * is set when the whole path resolved, so its last node is the target. */
static void print_walk(const struct walk *w, int resolved)
{
	int marks = 0;
	for (size_t i = 0; i < w->n; i++) {
		const struct node *n = &w->v[i];
		if (!n->err && (has_acl(n) || acl_unknown(n)))
			marks = 1;
	}
	/* Columns before the name, apart from -Z, which namei sizes per line.
	 * The ACL marker column exists only when some component has or may
	 * have an ACL, so ACL-free output is byte-identical to namei. */
	int fixed = (opt.modes ? 10 : 1) + marks + (opt.owners ? uw + gw + 2 : 0) +
		    (opt.vertical ? 0 : 1) + 1;
	struct noted seen = {0};
	int user_state = 0;

	for (size_t i = 0; i < w->n; i++) {
		const struct node *n = &w->v[i];
		int base = fixed + 2 * n->level;
		if (n->err) {
			/* Aligned with the other names. namei leaves the -Z label
			 * out of this line, so with -Z it starts where the label
			 * column does. */
			printf("%*s%s - %s\n", base, "", n->name, strerror(n->err));
			continue;
		}
		char mode[11];
		mode_str(n->st.st_mode, mode);
		if (n->mountpoint)
			mode[0] = 'D';
		if (!opt.vertical)
			printf("%*s", 1 + 2 * n->level, "");
		if (opt.modes)
			fputs(mode, stdout);
		else
			putchar(mode[0]);
		if (marks)
			putchar(has_acl(n) ? '+' : acl_unknown(n) ? '?' : ' ');
		if (opt.owners) {
			putchar(' ');
			print_padded(n->owner, uw);
			putchar(' ');
			print_padded(n->group, gw);
		}
		/* namei pads each label to its own length + 1, not to a column. */
		int namecol = base;
		if (opt.context) {
			if (n->ctx)
				printf(" %s ", n->ctx);
			else
				fputs(" ?", stdout);
			namecol += n->ctx ? width(n->ctx) + 2 : 2;
		}
		if (opt.vertical)
			printf("%*s", 2 * n->level, "");
		printf(" %s", n->name);
		if (n->link) {
			char *link = safe(n->link);
			printf(" -> %s", link);
			free(link);
		}
		if (opt.fslabel && n->fs_changed && n->fs)
			print_mount(n->fs);
		putchar('\n');

		int col = namecol + 2;
		if (!opt.compact && !opt.default_only) {
			if (n->acc.err)
				print_acl_error(n, n->acc.err, "access", col, &seen);
			else if (acl_extended(&n->acc))
				print_acl(&n->acc, "", col);
		}
		if (!opt.compact && !opt.access_only) {
			if (n->def.err)
				print_acl_error(n, n->def.err, "default", col, &seen);
			else
				print_acl(&n->def, "default:", col);
		}
		if (who.on)
			print_user_note(n, col, resolved && i + 1 == w->n, &user_state);
	}
	free(seen.v);
}

static void free_walk(struct walk *w)
{
	for (size_t i = 0; i < w->n; i++) {
		struct node *n = &w->v[i];
		free(n->name);
		free(n->link);
		free(n->owner);
		free(n->group);
		free(n->ctx);
		free(n->acc.e);
		free(n->def.e);
	}
	free(w->v);
}

static void usage(FILE *out)
{
	fputs("Usage: namei-acl [options] <pathname>...\n"
	      "\n"
	      "Follow a pathname until a terminal point is found, like namei(1), and\n"
	      "show the POSIX ACL of every component. Works on NFSv3 mounts, where the\n"
	      "client fetches ACLs from the server via NFSACL.\n"
	      "\n"
	      "namei options:\n"
	      "  -x, --mountpoints  show mount point directories with a 'D'\n"
	      "  -m, --modes        show the mode bits of each file\n"
	      "  -o, --owners       show owner and group name of each file\n"
	      "  -l, --long         use a long listing format (-m -o -v)\n"
	      "  -n, --nosymlinks   don't follow symlinks\n"
	      "  -v, --vertical     vertical align of modes and owners\n"
	      "  -Z, --context      print any security context of each file\n"
	      "\n"
	      "ACL options:\n"
	      "  -a, --access       show only access ACLs\n"
	      "  -d, --default      show only default ACLs of directories\n"
	      "  -N, --numeric      show numeric user and group IDs in ACL entries\n"
	      "  -c, --compact      only mark ACLs with '+', don't list entries\n"
	      "  -f, --filesystem   show filesystem type and source where a mount is entered\n"
	      "  -u, --user USER    show where USER is denied search on the way and\n"
	      "                     USER's rights (rwx) on the file the path leads to\n"
	      "\n"
	      "  -h, --help         display this help\n"
	      "  -V, --version      display version\n"
	      "\n"
	      "Environment:\n"
	      "  NAMEI_ACL_MOUNTINFO   mount table to read instead of /proc/self/mountinfo\n",
	      out);
}

/* -u USER: a user name, or a numeric uid that need not have a passwd entry
 * (then without supplementary groups). */
static int set_user(const char *arg)
{
	struct passwd *pw = getpwnam(arg);
	char *end;
	errno = 0;
	unsigned long id = strtoul(arg, &end, 10);
	int numeric = arg[0] >= '0' && arg[0] <= '9' && !*end && !errno && id == (uid_t)id;
	if (!pw && numeric)
		pw = getpwuid((uid_t)id);
	who.on = 1;
	if (!pw) {
		if (!numeric) {
			char *s = safe(arg);
			fprintf(stderr, "namei-acl: %s: no such user\n", s);
			free(s);
			return -1;
		}
		who.uid = (uid_t)id;
		who.name = xstrdup(arg);
		return 0;
	}
	who.uid = pw->pw_uid;
	gid_t gid = pw->pw_gid;
	char *login = xstrdup(pw->pw_name);
	who.name = safe(login);
	int cap = 32, n = cap;
	who.groups = xmalloc((size_t)cap * sizeof *who.groups);
	while (getgrouplist(login, gid, who.groups, &n) < 0) {
		cap = n > cap ? n : cap * 2;
		who.groups = xrealloc(who.groups, (size_t)cap * sizeof *who.groups);
		n = cap;
	}
	who.ngroups = n;
	free(login);
	return 0;
}

int main(int argc, char **argv)
{
	static const struct option longopts[] = {
		{"mountpoints", no_argument, NULL, 'x'},
		{"modes", no_argument, NULL, 'm'},
		{"owners", no_argument, NULL, 'o'},
		{"long", no_argument, NULL, 'l'},
		{"nosymlinks", no_argument, NULL, 'n'},
		{"vertical", no_argument, NULL, 'v'},
		{"context", no_argument, NULL, 'Z'},
		{"access", no_argument, NULL, 'a'},
		{"default", no_argument, NULL, 'd'},
		{"numeric", no_argument, NULL, 'N'},
		{"compact", no_argument, NULL, 'c'},
		{"filesystem", no_argument, NULL, 'f'},
		{"user", required_argument, NULL, 'u'},
		{"help", no_argument, NULL, 'h'},
		{"version", no_argument, NULL, 'V'},
		{NULL, 0, NULL, 0},
	};
	int c;
	const char *user = NULL;
	while ((c = getopt_long(argc, argv, "xmolnvZadNcfu:hV", longopts, NULL)) != -1) {
		switch (c) {
		case 'x': opt.mountpoints = 1; break;
		case 'm': opt.modes = 1; break;
		case 'o': opt.owners = 1; break;
		case 'l': opt.modes = opt.owners = opt.vertical = 1; break;
		case 'n': opt.nofollow = 1; break;
		case 'v': opt.vertical = 1; break;
		case 'Z': opt.context = 1; break;
		case 'a': opt.access_only = 1; opt.default_only = 0; break;
		case 'd': opt.default_only = 1; opt.access_only = 0; break;
		case 'N': opt.numeric = 1; break;
		case 'c': opt.compact = 1; break;
		case 'f': opt.fslabel = 1; break;
		case 'u': user = optarg; break;
		case 'h': usage(stdout); return EXIT_SUCCESS;
		case 'V': puts("namei-acl " NAMEI_ACL_VERSION); return EXIT_SUCCESS;
		default: usage(stderr); return EXIT_FAILURE;
		}
	}
	if (optind == argc) {
		fputs("namei-acl: pathname argument is missing\n", stderr);
		usage(stderr);
		return EXIT_FAILURE;
	}

	/* Localized error messages, as in namei. */
	setlocale(LC_ALL, "");
	if (access("/proc/self/fd", F_OK) < 0) {
		fprintf(stderr, "namei-acl: /proc/self/fd: %s (namei-acl needs /proc mounted)\n",
			strerror(errno));
		return EXIT_FAILURE;
	}
	int cwd = open(".", O_PATH | O_DIRECTORY | O_CLOEXEC);
	if (cwd < 0) {
		perror("namei-acl: current directory");
		return EXIT_FAILURE;
	}
	load_mounts();
	if (user && set_user(user) < 0)
		return EXIT_FAILURE;

	int rc = EXIT_SUCCESS;
	for (int i = optind; i < argc; i++) {
		if (!*argv[i]) { /* like namei: no output, but a failure */
			rc = EXIT_FAILURE;
			continue;
		}
		char *shown = safe(argv[i]);
		printf("f: %s\n", shown);
		free(shown);
		struct walk w = {0};
		int fd = walk(&w, argv[i], cwd, 0, 0);
		if (fd < 0)
			rc = EXIT_FAILURE;
		else
			close(fd);
		print_walk(&w, fd >= 0);
		free_walk(&w);
	}
	close(cwd);
	return rc;
}
