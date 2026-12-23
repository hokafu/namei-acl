// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * LD_PRELOAD shim for tests/run.sh: presents data the test machine cannot
 * provide without root.
 *
 *   SHIM_USER_NAME  name getpwuid() returns for the user running the tests
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pwd.h>
#include <stdlib.h>
#include <unistd.h>

struct passwd *getpwuid(uid_t uid)
{
	static struct passwd *(*real)(uid_t);
	static struct passwd pw;
	if (!real)
		real = (struct passwd *(*)(uid_t))dlsym(RTLD_NEXT, "getpwuid");
	struct passwd *r = real(uid);
	const char *name = getenv("SHIM_USER_NAME");
	if (!r || !name || uid != getuid())
		return r;
	pw = *r;
	pw.pw_name = (char *)name;
	return &pw;
}
