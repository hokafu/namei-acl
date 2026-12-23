# namei-acl

`namei` with ACLs. namei-acl follows each pathname to its end like
[namei(1)](https://man7.org/linux/man-pages/man1/namei.1.html) and shows the
POSIX ACL of every component, so you can see at a glance which directory on
the way to a file grants or blocks access.

It works on local filesystems and on **NFSv3** mounts, where the Linux client
fetches ACLs from the server over the NFSACL side protocol.

```
$ namei-acl -l test-acl/dir-with-default/file-defalt-acl-applied
f: test-acl/dir-with-default/file-defalt-acl-applied
drwxrwxr-x  eigen eigen test-acl
drwxrwxr-x+ eigen eigen dir-with-default
                          default:user::rwx
                          default:user:mark:--x
                          default:group::rwx
                          default:mask::rwx
                          default:other::r-x
-rw-rw-r--+ eigen eigen file-defalt-acl-applied
                          user::rw-
                          user:mark:--x                #effective:---
                          group::rwx                   #effective:rw-
                          mask::rw-
                          other::r--
```

## Build and install

Needs a C compiler and make; namei-acl has no library dependencies. It runs on
Linux and needs `/proc` mounted, which it uses to read attributes through
file descriptors.

```sh
make
make check                          # optional: run the tests
make install                        # to /usr/local/bin and /usr/local/share/man
make install PREFIX="$HOME/.local"  # or somewhere else
```

`man ./namei-acl.1` reads the manual page without installing it.

## Usage

```
namei-acl [options] <pathname>...
```

namei-acl is a drop-in for namei: it accepts the same options, and on paths
without ACLs its output is byte-identical to namei's, apart from escaped
control characters and the cases under [Differences from namei](#differences-from-namei).

### namei options

| Option | Effect |
|---|---|
| `-x`, `--mountpoints` | show mount point directories with a `D` |
| `-m`, `--modes` | show the mode bits of each file |
| `-o`, `--owners` | show owner and group name of each file |
| `-l`, `--long` | long listing format (`-m -o -v`) |
| `-n`, `--nosymlinks` | don't follow symlinks |
| `-v`, `--vertical` | vertical align of modes and owners |
| `-Z`, `--context` | print the SELinux security context of each file (`?` if none) |

### ACL options

| Option | Effect |
|---|---|
| `-a`, `--access` | show only access ACLs |
| `-d`, `--default` | show only default ACLs of directories |
| `-N`, `--numeric` | show numeric user and group IDs in ACL entries |
| `-c`, `--compact` | only mark ACLs with `+`, don't list entries |
| `-f`, `--filesystem` | show filesystem type and source where a mount is entered |
| `-u`, `--user USER` | show where USER is denied search on the way, and USER's rights on the file the path leads to |

### Reading the output

- A `+` after the mode or type marks a component with an ACL, as in `ls -l`.
  A `?` marks one whose ACL could not be read (for example on an NFS mount
  with `noacl`), so "unknown" never looks like "no ACL". The column appears
  only when some component has or may have an ACL.
- ACL entries are listed under the component they belong to, in `getfacl`
  format. Access ACLs are shown when they go beyond the mode bits; default
  ACLs of directories are always shown.
- `#effective:` shows the rights left after the mask, as `getfacl` does.
- With `-u USER`, notes show the first directory on the way that USER cannot
  search (`# USER: no search (x) permission`) and USER's rights on the
  target (`# USER: r-x`), from the mode bits and the access ACL as acl(5)
  checks them, with USER's groups from the user database. A read-only mount
  takes away `w`. Rights namei-acl cannot see are reported as unknown:
  unreadable ACLs (NFS `noacl`, NFSv4 ACLs) and root on NFS. Not checked:
  SELinux and AppArmor, capabilities other than root's, immutable files,
  and a login session that started before a group change.
- Symlinks are followed and their targets are walked indented below them.
- The exit status is 1 if any pathname could not be fully resolved.
- Control characters, invalid UTF-8 and backslashes in names, link targets,
  user names and labels are printed as `\xHH` (`\\`), so a crafted file name
  cannot inject terminal escapes or fake output lines.

### Differences from namei

namei-acl resolves each component through a file descriptor for the directory
before it, so every line describes the file the kernel would actually reach,
even if files are renamed during the walk. This and a few other choices make
the output differ from namei in these cases:

- `..` is resolved the way the kernel does it: after a symlink, `..` goes to
  the parent of the link's target, where namei goes to the parent of the
  link itself.
- `-x` marks a directory with `D` when the mount table lists it, so a `.` or
  `..` that lands on a mount point, and a bind mount from the same device, are
  marked too; namei compares each component's device with the previous one.
- Symlink loops are followed to the kernel's limit of 40 links and end in a
  "Too many levels of symbolic links" line; namei stops at 20 with a warning.
- A link that cannot be read (such as `/proc/1/cwd` as a normal user) gives
  an error line and the next pathname is still walked; namei stops.
- util-linux 2.39 to 2.42 print the name of a component namei cannot stat
  one column too far right
  ([util-linux#4839](https://github.com/util-linux/util-linux/issues/4839),
  fixed upstream). namei-acl aligns it with the other names, as namei 2.38
  and earlier do.

## NFS

On NFSv3 the Linux client presents server ACLs as the same
`system.posix_acl_*` attributes as a local filesystem, so namei-acl reads them
the same way. When they are not available, namei-acl says why, once per mount:

| Note | Cause |
|---|---|
| `# ACLs hidden: mounted with noacl` | the client mounted with `noacl` |
| `# ACLs unavailable: server does not support NFSACL` | the server has no NFSACL service |
| `# NFSv4: POSIX ACLs unavailable; NFSv4 ACLs need nfs4_getfacl` | NFSv4 mount |

NFSv4 ACLs use a different model and are out of scope; use `nfs4_getfacl`
from nfs4-acl-tools for those.

`-f` labels each filesystem the path enters, including NFS version and
`noacl`, for example `[nfs 10.0.0.5:/export/proj vers=3 noacl]`.

## Testing

`make check` runs `tests/run.sh`. It needs `setfacl` and `getfacl` (package
`acl`) for the ACL tests and `namei` (util-linux) for the comparison tests;
each group is skipped with a message when its tools are missing. The tests
create their files in `tests/tmp.*` and remove them afterwards.

The tests check:

- ACL entries, mask and default ACLs, entry for entry against `getfacl`
- output against `namei` for every namei option, including exit codes
- symlinks, loops, `.` and `..`, missing components, relative paths
- NFS mount labels and notes, using a synthetic mount table
  (`NAMEI_ACL_MOUNTINFO`, see below)
- owner column widths with wide (CJK) user names against `namei`, in a
  UTF-8 and the C locale; `tests/shim.c`, preloaded, renames the test user
- `-u` with mode bits, named user and group entries, the mask, root,
  read-only mounts and unreadable ACLs

Not covered: real NFS and autofs mounts, and real SELinux labels.

## Environment

| Variable | Effect |
|---|---|
| `NAMEI_ACL_MOUNTINFO` | mount table to read instead of `/proc/self/mountinfo` (used by the tests) |

## License

namei-acl is free software, licensed under the GNU General Public License,
version 2 or (at your option) any later version, the same as namei. See
[LICENSE](LICENSE).
