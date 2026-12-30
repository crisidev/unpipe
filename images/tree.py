# A distro image's tree, as a tar for mkfs.erofs --tar=f (images/distro.nix):
# a distribution's container image for one architecture, its layers merged,
# every member as it is (owners, modes) but Docker Hub's policy-rc.d and the
# image's own user, plus what unkernel's Debian image has that a boot needs:
# kw-init as /sbin/init, /usr/lib/kw-distro and kw-image, the user "user"
# (uid 1000; sudo without a password once the base installs sudo), and a host
# name. The base setup (packages/core/src/guest.ts) installs the rest.
#
#   python3 -I tree.py ARCHIVE KW-INIT SUDOERS DISTRO IMAGE-ID OUT
#
# DISTRO is the name the image gives itself (/usr/lib/kw-distro).
# ARCHIVE is a docker archive (dockerTools.pullImage).
import io, json, posixpath, sys, tarfile

archive, kwinit, sudoers, distro, image_id, out = sys.argv[1:7]
EPOCH = 1765411006  # fixed: the same tree every time
# Ubuntu's image has a user of its own, with the uid ours needs.
DROP_USER = "ubuntu"

tree = {}  # path -> (member, data)
outer = tarfile.open(archive)
(manifest,) = json.load(outer.extractfile("manifest.json"))
for layer in manifest["Layers"]:
    tin = tarfile.open(fileobj=outer.extractfile(layer))
    for m in tin:
        path = m.name.removeprefix("./").strip("/")
        if path in ("", "."):
            continue
        parent, base = posixpath.split(path)
        if base.startswith(".wh."):  # deletes what a layer below has
            opaque = base == ".wh..wh..opq"
            gone = parent if opaque else posixpath.join(parent, base[len(".wh."):])
            for p in [p for p in tree if p.startswith(gone + "/") or (p == gone and not opaque)]:
                del tree[p]
            continue
        m.name = path
        tree[path] = (m, tin.extractfile(m).read() if m.isreg() else None)


def real(path):
    """path with the links among its directories followed (Fedora: /usr/sbin is bin)."""
    *dirs, base = path.split("/")
    at = ""
    for d in dirs:
        at = posixpath.join(at, d)
        for _ in range(8):
            m = tree.get(at, (None,))[0]
            if m is None or not m.issym():
                break
            at = posixpath.normpath(posixpath.join("/", posixpath.dirname(at), m.linkname)).strip("/")
    return posixpath.join(at, base)


def add(path, data=None, mode=0o644, uid=0, gid=0, kind=tarfile.REGTYPE, link=""):
    path = real(path)
    m = tarfile.TarInfo(path)
    m.type, m.mode, m.uid, m.gid, m.mtime, m.linkname = kind, mode, uid, gid, EPOCH, link
    m.uname = m.gname = ""
    tree[path] = (m, data)


def account(path, line, members=False):
    """The image's file without DROP_USER, with our user's line."""
    if path not in tree:
        return add(path, f"{line}\n".encode())
    m, data = tree[path]
    lines = [l for l in data.decode().splitlines() if l.split(":")[0] != DROP_USER]
    if members:  # the last field: who is in the group
        lines = [f"{h}:{','.join(u for u in who.split(',') if u != DROP_USER)}" for h, _, who in (l.rpartition(":") for l in lines)]
    tree[path] = (m, "".join(f"{l}\n" for l in [*lines, line]).encode())


for path in ("etc/passwd", "etc/group", "etc/shadow"):
    if path not in tree:
        sys.exit(f"the image has no {path}")
# Docker Hub's: stops packages from starting their services, as in a docker
# build. A machine starts them (unkernel's image has none either).
tree.pop("usr/sbin/policy-rc.d", None)
for p in [p for p in tree if p == f"home/{DROP_USER}" or p.startswith(f"home/{DROP_USER}/")]:
    del tree[p]
account("etc/passwd", "user:x:1000:1000::/home/user:/bin/bash")
account("etc/group", "user:x:1000:", members=True)
account("etc/shadow", "user:*:20000:0:99999:7:::")
account("etc/gshadow", "user:!::", members=True)
account("etc/subuid", "user:100000:65536")
account("etc/subgid", "user:100000:65536")
add("etc/hostname", b"unkernel\n")  # as unkernel's image
# docker supplies it at run time; a machine needs its own
add("etc/hosts", b"127.0.0.1\tlocalhost\n127.0.1.1\tunkernel\n::1\tlocalhost ip6-localhost ip6-loopback\n")
add("home/user", kind=tarfile.DIRTYPE, mode=0o700, uid=1000, gid=1000)
for path, (m, data) in list(tree.items()):
    if path.startswith("etc/skel/") and m.isreg():
        add("home/user/" + path.removeprefix("etc/skel/"), data, mode=m.mode, uid=1000, gid=1000)
add("usr/lib/kw-distro", f"{distro}\n".encode())
add("usr/lib/kw-image", f"{image_id}\n".encode())
add("usr/local/sbin/kw-init", open(kwinit, "rb").read(), mode=0o755)
add("usr/sbin/init", kind=tarfile.SYMTYPE, mode=0o777, link="/usr/local/sbin/kw-init")
if "etc/sudoers.d" not in tree:
    add("etc/sudoers.d", kind=tarfile.DIRTYPE, mode=0o755)
add("etc/sudoers.d/kw-user", open(sudoers, "rb").read(), mode=0o440)

with tarfile.open(out, "w", format=tarfile.PAX_FORMAT) as tout:
    # Hard links last: what they name comes before them.
    for path in sorted(tree, key=lambda p: (tree[p][0].islnk(), p)):
        m, data = tree[path]
        m.size = len(data) if data is not None else 0
        if m.islnk():
            m.linkname = m.linkname.removeprefix("./").strip("/")
        tout.addfile(m, io.BytesIO(data) if data is not None else None)
