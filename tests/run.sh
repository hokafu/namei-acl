#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Functional tests for namei-acl. Run from the project root: make check
set -u
export LC_ALL=C # error messages are compared in English
cd "$(dirname "$0")/.."
umask 022

BIN=$PWD/namei-acl
T=$(mktemp -d -p "$PWD/tests" tmp.XXXXXX) || exit 1
# A default ACL inherited from the checkout would leak into every test file.
command -v setfacl >/dev/null && setfacl -b -k "$T" 2>/dev/null
trap 'rm -rf "$T"' EXIT

pass=0 fail=0
ok()  { pass=$((pass + 1)); echo "ok   $1"; }
bad() { fail=$((fail + 1)); echo "FAIL $1"; printf '%s\n' "$out" | sed 's/^/     | /'; }
expect()    { if grep -qF -- "$2" <<<"$out"; then ok "$1"; else bad "$1 (missing: $2)"; fi; }
expect_no() { if grep -qF -- "$2" <<<"$out"; then bad "$1 (unexpected: $2)"; else ok "$1"; fi; }
expect_rc() { if [ "$rc" -eq "$2" ]; then ok "$1"; else bad "$1 (rc=$rc, want $2)"; fi; }
expect_re() { if grep -qE -- "$2" <<<"$out"; then ok "$1"; else bad "$1 (missing /$2/)"; fi; }
# The root component line in the default (namei) format; a parent directory
# of the checkout with an ACL adds a marker column.
has_root() { grep -qxE ' d[ +?]? /' <<<"$out"; }
# maj:min of a file's device, as mountinfo writes it (stat %Hd needs coreutils 9).
devnum() {
	local d; d=$(stat -c %d "$1")
	echo "$(( (d >> 8 & 0xfff) | (d >> 32 & ~0xfff) )):$(( (d & 0xff) | (d >> 12 & ~0xff) ))"
}
run() { out=$("$BIN" "$@" 2>&1); rc=$?; }

me=$(id -un) uid=$(id -u) gid=$(id -g)
mkdir -p "$T/a/b" && echo hi >"$T/a/b/file"

# Plain walk: namei's short format by default, long with -l, no ACL column.
run "$T/a/b/file"
expect_rc "plain walk exits 0" 0
if has_root; then ok "plain walk lists root"; else bad "plain walk lists root"; fi
expect_re "plain walk lists file" "^ -[ +?]? file$"
out=$(cd "$T/a/b" && "$BIN" -l file 2>&1)
expect "long walk lists file" "-rw-r--r-- $me"
expect_no "no ACL column without ACLs" "+"

# ACL tests need setfacl/getfacl (package "acl") and a filesystem with ACLs.
acl_ok=0
if ! command -v setfacl >/dev/null || ! command -v getfacl >/dev/null; then
	echo "skip ACL tests: setfacl/getfacl not installed (package acl)"
elif ! setfacl -m "u:$me:rwx,m::r--" "$T/a/b/file" 2>/dev/null; then
	echo "skip ACL tests: filesystem lacks POSIX ACL support"
else
	acl_ok=1
fi

# ACL entry lines of namei-acl and getfacl, normalized to "entry[ #effective:x]".
acl_lines()  { grep -E '^ +(default:)?(user|group|mask|other):' | sed -E 's/^ +//; s/[[:space:]]+#effective:/ #effective:/'; }
facl_lines() { sed -E '/^$/d; s/[[:space:]]+#effective:/ #effective:/'; }
same_as_getfacl() { # <test name> <namei-acl flags> <getfacl flags> <path>
	local want got
	want=$(getfacl -pc $3 "$4" 2>&1 | facl_lines)
	# Relative to the parent, so ACLs of directories above don't show up.
	got=$(cd "$(dirname "$4")" && "$BIN" $2 "$(basename "$4")" 2>&1 | acl_lines)
	if [ -n "$want" ] && [ "$want" = "$got" ]; then ok "$1"; else
		out=$(diff <(echo "$want") <(echo "$got")); bad "$1 (< getfacl, > namei-acl)"
	fi
}

if [ "$acl_ok" = 1 ]; then
	# Mask cuts the named user's rwx down to r--.
	run -l "$T/a/b/file"
	expect "ACL marker on file" "-rw-r--r--+ $me"
	expect "ACL column padded for other components" "drwxr-xr-x  $me"
	expect "named user entry" "user:$me:rwx"
	expect "effective rights under mask" "#effective:r--"
	expect "mask entry" "mask::r--"
	run -lN "$T/a/b/file"
	expect "-N: numeric ids in ACL entries" "user:$uid:rwx"
	expect "-N: owner column keeps names" "-rw-r--r--+ $me"
	run -c "$T/a/b/file"
	expect_no "compact hides entries" "mask::"

	setfacl -d -m "g:$gid:rwx,o::---" "$T/a/b"
	run -l "$T/a/b"
	expect "default ACL sets marker" "drwxr-xr-x+ $me"
	expect "default ACL shown by default" "default:group:$(id -gn):rwx"
	run -a "$T/a/b"
	expect_no "-a hides default ACL" "default:"
	run -d "$T/a/b/file"
	expect_no "-d hides access ACL" "mask::r--"

	# Directory with a default ACL but only a minimal access ACL (the reported case).
	mkdir "$T/a/dd" && setfacl -d -m "u:$me:x" "$T/a/dd"
	run "$T/a/dd"
	expect "default-only dir shows default ACL" "default:user:$me:--x"
	run "$T/a/dd/"
	expect "trailing slash shows default ACL" "default:mask::"

	# Entry-for-entry agreement with getfacl; 4242/4343 resolve to no name.
	mkdir -p "$T/x/d" && touch "$T/x/f"
	setfacl -m "u:$me:rw,u:4242:r,g:$gid:rwx,g:4343:x,m::rw" "$T/x/f"
	setfacl -m "u:4242:rwx,m::r-x" "$T/x/d"
	setfacl -d -m "u:$me:rwx,g:4343:r,o::---" "$T/x/d"
	same_as_getfacl "file ACL matches getfacl" "" "" "$T/x/f"
	same_as_getfacl "file ACL matches getfacl -n" "-N" "-n" "$T/x/f"
	same_as_getfacl "dir access+default ACL matches getfacl" "" "" "$T/x/d"
	same_as_getfacl "dir ACL matches getfacl -n" "-N" "-n" "$T/x/d"
	if [ -d /var/log/journal ] && getfacl -pc /var/log/journal 2>/dev/null | grep -q '^group:'; then
		same_as_getfacl "system ACL matches getfacl (/var/log/journal)" "" "" /var/log/journal
	else
		echo "skip system ACL test: /var/log/journal has no group ACL"
	fi
	run -a -d "$T/x/d"
	expect "-a -d: last one wins (default)" "default:group:4343:r--"
	expect_no "-a -d: access ACL hidden" "user:4242:rwx"
	run -d -a "$T/x/d"
	expect "-d -a: last one wins (access)" "user:4242:rwx"
	expect_no "-d -a: default ACL hidden" "default:"
fi

# Symlinks: followed and nested by default, left alone with -n.
ln -s b/file "$T/a/rel" && ln -s "$T/a/b" "$T/abs"
run "$T/a/rel"
expect "symlink shown with target" "rel -> b/file"
expect_re "symlink target walked, nested" "^   -\+? file$"
run "$T/abs/file"
expect_rc "absolute symlink resolves" 0
run -n "$T/a/rel"
expect_no "-n does not walk target" " file"
run "$T/a/b/../b/./file"
expect_rc "dot and dotdot components" 0
expect_re "dotdot listed as a component" "^ d[ +?]? \.\.$"
expect_re "dot listed as a component" "^ d[ +?]? \.$"

# Failures.
run "$T/a/missing/x"
expect_rc "missing component exits 1" 1
expect "missing component reported" " missing - No such file or directory"
mkdir "$T/m" && out=$(cd "$T" && "$BIN" m/gone 2>&1)
expect_re "missing component aligned with names" "^   gone - No such file or directory$"
ln -s loop "$T/loop"
run "$T/loop"
expect "symlink loop stops" "Too many levels of symbolic links"
run "$T/a/b/file/x"
expect "file used as directory" " x - Not a directory"
run ""
expect_rc "empty path exits 1" 1
expect_no "empty path prints nothing, like namei" "f:"
run "$T/a/b/file" "$T/nope"
expect_rc "one bad path of two exits 1" 1
expect "first path still walked" "f: $T/a/b/file"
expect "second path reported" " nope - No such file or directory"

# Relative path walks from cwd.
out=$(cd "$T/a" && "$BIN" b/file 2>&1); rc=$?
expect_rc "relative path" 0
if has_root; then bad "relative path skips root"; else ok "relative path skips root"; fi

# Mount labels (-f), using a synthetic mountinfo for the test dir.
dev=$(devnum "$T/a")
printf '1 0 %s / %s rw - nfs 10.0.0.5:/export/proj rw,vers=3,rsize=1048576,noacl,addr=10.0.0.5\n' \
	"$dev" "$T/a" >"$T/mountinfo"
out=$(NAMEI_ACL_MOUNTINFO=$T/mountinfo "$BIN" "$T/a/b/file" 2>&1)
expect_no "mount label hidden without -f" "["
out=$(NAMEI_ACL_MOUNTINFO=$T/mountinfo "$BIN" -f "$T/a/b/file" 2>&1)
expect "NFSv3 mount annotated with -f" " a  [nfs 10.0.0.5:/export/proj vers=3 noacl]"
if [ "$(grep -c '\[nfs' <<<"$out")" -eq 1 ]; then ok "mount noted once"; else bad "mount noted once"; fi
out=$(NAMEI_ACL_MOUNTINFO=$T/mountinfo "$BIN" -x "$T/a/b/file" 2>&1)
expect_re "-x marks mount point from mount table" "^ D +a$"
printf '1 0 %s / %s rw - ext4 /dev/x rw\n' "$dev" "$T/a/b/file" >"$T/mountinfo"
out=$(NAMEI_ACL_MOUNTINFO=$T/mountinfo "$BIN" -x "$T/a/b/file" 2>&1)
expect_re "-x leaves a file mount point (bind mount) as a file" "^ -[ +?]? file$"
printf '1 0 %s / %s rw - nfs4 srv:/ rw,vers=4.2\n' "$dev" "$T/a\\040x" >"$T/mountinfo"
mkdir "$T/a x"
out=$(NAMEI_ACL_MOUNTINFO=$T/mountinfo "$BIN" -f "$T/a x" 2>&1)
expect "escaped mountpoint and nfs4" "a x  [nfs4 srv:/ vers=4]"

# Byte-identical to namei(1) on ACL-free paths, for every namei option, and
# the same exit code for each path alone. Run from $T so no ACL above it
# shows up. /proc/sys/kernel crosses root-owned mount points; n/rel is a
# nested symlink; n/gone stops on an error; n/dang dangles; n/ld/ is a link
# to a directory with a trailing slash; the order grows owner widths.
if command -v namei >/dev/null; then
	mkdir -p "$T/n/b" && touch "$T/n/b/file" && ln -s b/file "$T/n/rel"
	ln -s nowhere "$T/n/dang" && ln -s b "$T/n/ld"
	paths=(/proc/sys/kernel n/rel n/b/file n/gone/x n/dang n/ld/ n/ld/file "" /etc/passwd/.. /etc/passwd/)
	# util-linux 2.39 to 2.42 print the name of an entry namei cannot stat
	# one column too far right unless -Z is given (util-linux #4839, fixed
	# in master); namei-acl aligns it with the other names, like namei 2.38.
	shift_err=0
	[[ $(cd "$T" && namei n-missing 2>&1) == *$'\n    n-missing - '* ]] && shift_err=1
	has_z=1
	namei -Z / >/dev/null 2>&1 || {
		has_z=0
		echo "skip namei -Z comparison: namei has no -Z (util-linux before 2.39 or built without SELinux)"
	}
	for f in "" -m -o -mo -v -mv -ov -l -x -lx -n -ln -Z -lZ -xmovnZ; do
		[ "$has_z" = 1 ] || case $f in *Z*) continue ;; esac
		diffs=
		want=$(cd "$T" && namei $f "${paths[@]}" 2>&1); wrc=$?
		[ "$shift_err" = 1 ] && [[ $f != *Z* ]] &&
			want=$(sed -E 's/^ ( *[^ ]+ - [A-Z][a-z ]+)$/\1/' <<<"$want")
		got=$(cd "$T" && "$BIN" $f "${paths[@]}" 2>&1); rc=$?
		[ "$want" = "$got" ] && [ "$wrc" = "$rc" ] ||
			diffs=$(diff <(echo "$want") <(echo "$got"); echo "rc namei=$wrc namei-acl=$rc")
		for p in "${paths[@]}"; do
			(cd "$T" && namei $f "$p" >/dev/null 2>&1); wrc=$?
			(cd "$T" && "$BIN" $f "$p" >/dev/null 2>&1); rc=$?
			[ "$wrc" = "$rc" ] || diffs+=$'\n'"exit code for '$p': namei=$wrc namei-acl=$rc"
		done
		if [ -z "$diffs" ]; then ok "same as namei ${f:-(no options)}"; else
			out=$diffs; bad "same as namei ${f:-(no options)} (< namei, > namei-acl)"
		fi
	done
else
	echo "skip namei comparison: namei not installed"
fi

# Security review fixes.
# 1: control characters, escapes and backslashes in names are escaped.
mkdir "$T/s"
ln -s $'data\n   user:alice:---\e[2K' "$T/s/inject"
run "$T/s/inject"
expect "newline and ESC escaped in link target" 'inject -> data\x0a   user:alice:---\x1b[2K'
if grep -qx '   user:alice:---' <<<"$out"; then bad "no forged ACL line"; else ok "no forged ACL line"; fi
touch "$T/s/"$'tab\tback\\slash\xff\xc2\x9b'"é"
run "$T/s/"$'tab\tback\\slash\xff\xc2\x9b'"é"
expect "tab, backslash, invalid UTF-8 and C1 escaped, UTF-8 kept" 'tab\x09back\\slash\xff\xc2\x9bé'
out=$("$BIN" $'/nope\e]0;owned\a' 2>&1)
expect "argument escaped in f: line" 'f: /nope\x1b]0;owned\x07'

# 3: ".." and "." resolve like the kernel; a file cannot be traversed.
run /etc/passwd/..
expect_rc "file/.. fails" 1
expect ".. after a file is not a directory" " .. - Not a directory"
run /etc/passwd/
expect_rc "file/ fails" 1
mkdir -p "$T/p" "$T/q" && touch "$T/only_here" && ln -s ../q "$T/p/L"
run -n "$T/p/L/../only_here"
expect_rc "-n: .. after a symlink is physical" 0
run "$T/p/L/../only_here"
expect_rc "follow: .. after a symlink is physical" 0

# 7: symlink targets longer than the initial 256-byte buffer are read whole.
# 1000 bytes grows it twice and fits XFS, whose limit is 1024.
long=$(printf 'x%.0s' {1..1000})
if ln -s "$long" "$T/s/long" 2>/dev/null; then
	run "$T/s/long"
	expect "1000-byte link target shown whole" "long -> $long"
else
	echo "skip long link target: filesystem refuses a 1000-byte symlink"
fi

# 4: unreadable ACLs are marked '?'; the NFS note appears per mount, also
# when the walk enters the mount through a symlink. /proc has no ACLs
# (EOPNOTSUPP), so a synthetic table presents it as an NFSv3 noacl mount.
printf '7 1 %s / /proc rw - nfs srv:/proc rw,vers=3,noacl\n' "$(devnum /proc)" >"$T/procinfo"
out=$(NAMEI_ACL_MOUNTINFO=$T/procinfo "$BIN" -c /proc/sys 2>&1)
expect_re "-c marks unreadable NFS ACL with ?" "^ d\? proc$"
expect_re "-c keeps local component unmarked" "^ d  /$"
out=$(NAMEI_ACL_MOUNTINFO=$T/procinfo "$BIN" -l /proc/sys 2>&1)
expect_re "? column aligned under -l" "^dr-xr-xr-x\? root +root +proc$"
out=$(NAMEI_ACL_MOUNTINFO=$T/procinfo "$BIN" /proc/sys 2>&1)
if [ "$(grep -c 'ACLs hidden: mounted with noacl' <<<"$out")" -eq 1 ]; then ok "NFS note once per mount"; else bad "NFS note once per mount"; fi
out=$(cd /proc && NAMEI_ACL_MOUNTINFO=$T/procinfo "$BIN" self/status 2>&1)
expect "NFS note when mount entered via symlink" "ACLs hidden: mounted with noacl"
out=$("$BIN" -c /proc/sys 2>&1)
expect_no "local filesystem without ACL support is not marked" "?"

# -u: where the user is denied search on the way, and the user's rights on
# the target, from mode bits and the access ACL as acl(5) checks them.
follows() { if [[ $out == *"$2"$'\n'"$3"* ]]; then ok "$1"; else bad "$1"; fi; }
uq() { out=$(cd "$T/u" && "$BIN" "$@" 2>&1); rc=$?; }
mkdir -p "$T/u/open/sub" "$T/u/shut" && touch "$T/u/open/sub/f" "$T/u/shut/f" "$T/u/none"
chmod 700 "$T/u/shut" && chmod 640 "$T/u/open/sub/f" && chmod 000 "$T/u/none"
uq -u "$me" open/sub/f
expect "-u: owner's rights on the target" "# $me: rw-"
expect_no "-u: nothing blocks the owner" "no search"
uq -u 0 -c none
expect "-u: root reads and writes a mode 000 file" "# root: rw-"
uq -u 0 -c open
expect "-u: root searches any directory" "# root: rwx"
uq -u 4242 -c shut/f
follows "-u: mode bits deny search" " d shut" "     # 4242: no search (x) permission"
expect "-u: target rights note the block" "# 4242: r-- (path blocked above)"
uq -u nosuchuser-namei-acl open
expect_rc "-u: unknown user fails" 1
expect "-u: unknown user reported" "nosuchuser-namei-acl: no such user"
if [ "$acl_ok" = 1 ] && ng=$(id -gn nobody 2>/dev/null); then
	setfacl -m u:nobody:--- "$T/u/open/sub"
	uq -u nobody -c open/sub/f
	follows "-u: named user entry denies search" " d+ sub" "      # nobody: no search (x) permission"
	setfacl -b "$T/u/open/sub" && setfacl -m "g:$ng:---" "$T/u/open"
	uq -u nobody -c open/sub/f
	follows "-u: matching group entry denies, though other allows" " d+ open" "      # nobody: no search (x) permission"
	setfacl -m "g:$ng:r-x,m::r--" "$T/u/open"
	uq -u nobody -c open
	expect "-u: mask limits the group class" "# nobody: r--"
else
	echo "skip -u ACL tests: ACL tests skipped or no user nobody"
fi
printf '1 0 %s / %s ro,relatime - ext4 /dev/x rw\n' "$(devnum "$T/u")" "$T/u" >"$T/romount"
out=$(NAMEI_ACL_MOUNTINFO=$T/romount "$BIN" -u "$me" -c "$T/u/open/sub/f" 2>&1)
expect "-u: read-only mount removes write" "# $me: r-- (read-only filesystem)"
out=$(NAMEI_ACL_MOUNTINFO=$T/procinfo "$BIN" -u "$me" -c /proc/sys 2>&1)
expect "-u: unreadable ACL makes search unknown" "# $me: search permission unknown (ACL unreadable)"
expect "-u: unreadable ACL makes rights unknown" "# $me: access unknown (ACL unreadable)"

# Owner columns are measured like namei: by display width in a UTF-8 locale,
# so each wide (CJK) character takes two columns. A name that does not
# convert in the locale, as non-ASCII in C, is shown as the numeric ID.
# tests/shim.c renames the test user, which only root could do for real.
u8=$(locale -a 2>/dev/null | grep -i -m1 -E '^(c|en_us)\.utf-?8$')
if [ -z "$u8" ]; then
	echo "skip wide owner names: no UTF-8 locale installed"
elif ! ${CC:-cc} -shared -fPIC -o "$T/shim.so" tests/shim.c -ldl 2>/dev/null; then
	echo "skip wide owner names: cannot build tests/shim.c"
else
	mkdir "$T/w" && touch "$T/w/f"
	wide() { (cd "$T" && LC_ALL=$1 LD_PRELOAD=$T/shim.so SHIM_USER_NAME=名前名前 "${@:2}" -l w/f / 2>&1); }
	out=$(wide "$u8" "$BIN")
	expect_re "wide owner name padded by display width" "^d[rwx-]{9} root {5}root"
	if command -v namei >/dev/null; then
		for loc in "$u8" C; do
			want=$(wide "$loc" namei) got=$(wide "$loc" "$BIN")
			if [ "$want" = "$got" ]; then ok "wide owner names same as namei ($loc)"; else
				out=$(diff <(echo "$want") <(echo "$got")); bad "wide owner names same as namei ($loc) (< namei, > namei-acl)"
			fi
		done
	fi
fi

echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
