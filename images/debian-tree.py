# A distro image's tree, as a tar for mkfs.erofs --tar=f (images/debian.nix):
# debian:trixie-slim's layer for one architecture, every member as
# it is (owners, modes) but Docker Hub's policy-rc.d, plus what unkernel's
# Debian image has that a boot needs: kw-init as /sbin/init,
# /usr/lib/kw-distro and kw-image, the user "user" (uid 1000; sudo without a
# password once the base installs sudo), and a host name. The base setup
# (packages/core/src/guest.ts) installs the rest.
#
#   python3 -I debian-tree.py ARCHIVE KW-INIT SUDOERS DISTRO IMAGE-ID OUT
#
# DISTRO is the name the image gives itself (/usr/lib/kw-distro).
#
# ARCHIVE is a docker archive of one layer (dockerTools.pullImage).
import io, json, sys, tarfile

archive, kwinit, sudoers, distro, image_id, out = sys.argv[1:7]
EPOCH = 1765411006  # fixed: the same tree every time
outer = tarfile.open(archive)
(manifest,) = json.load(outer.extractfile("manifest.json"))
if len(manifest["Layers"]) != 1:
    sys.exit(f"expected one layer, got {len(manifest['Layers'])}")
tin = tarfile.open(fileobj=outer.extractfile(manifest["Layers"][0]))
tout = tarfile.open(out, "w", format=tarfile.PAX_FORMAT)


def add(name, data=None, mode=0o644, uid=0, gid=0, kind=tarfile.REGTYPE, link=""):
    ti = tarfile.TarInfo(name)
    ti.type, ti.mode, ti.uid, ti.gid, ti.mtime, ti.linkname = kind, mode, uid, gid, EPOCH, link
    ti.uname = ti.gname = ""
    if data is not None:
        ti.size = len(data)
    tout.addfile(ti, io.BytesIO(data) if data is not None else None)


skel, seen = [], set()
root_lastchg = "20000"
appends = {
    "etc/passwd": "user:x:1000:1000::/home/user:/bin/bash\n",
    "etc/group": "user:x:1000:\n",
    "etc/gshadow": "user:!::\n",
    "etc/subuid": "user:100000:65536\n",
    "etc/subgid": "user:100000:65536\n",
}
# Docker Hub's: stops packages from starting their services, as in a docker
# build. A machine starts them (unkernel's image has none either).
DROP = {"usr/sbin/policy-rc.d"}
for m in tin:
    name = m.name.lstrip("./")
    seen.add(name)
    if name in DROP:
        continue
    if name.startswith(".wh.") or "/.wh." in name:
        sys.exit(f"a whiteout in a one-layer image: {name}")
    data = tin.extractfile(m).read() if m.isfile() else None
    if name == "etc/shadow":
        for line in data.decode().splitlines():
            if line.startswith("root:"):
                root_lastchg = line.split(":")[2] or root_lastchg
        data += f"user:*:{root_lastchg}:0:99999:7:::\n".encode()
    elif name in appends:
        data += appends.pop(name).encode()
    elif name == "etc/hostname":
        data = b"unkernel\n"  # as unkernel's image (the layer's is its builder's)
    if data is not None:
        m.size = len(data)
    tout.addfile(m, io.BytesIO(data) if data is not None else None)
    if name.startswith("etc/skel/") and m.isfile():
        skel.append((name[len("etc/skel/"):], data, m.mode))
for name in ("etc/passwd", "etc/group", "etc/shadow"):
    if name not in seen:
        sys.exit(f"the layer has no {name}")
if "etc/hosts" not in seen:  # docker supplies it at run time; a machine needs its own
    add("etc/hosts", b"127.0.0.1\tlocalhost\n127.0.1.1\tunkernel\n::1\tlocalhost ip6-localhost ip6-loopback\n")
add("home/user", kind=tarfile.DIRTYPE, mode=0o700, uid=1000, gid=1000)
for rel, data, mode in skel:
    add(f"home/user/{rel}", data, mode=mode, uid=1000, gid=1000)
add("usr/lib/kw-distro", f"{distro}\n".encode())
add("usr/lib/kw-image", f"{image_id}\n".encode())
add("usr/local/sbin/kw-init", open(kwinit, "rb").read(), mode=0o755)
add("usr/sbin/init", kind=tarfile.SYMTYPE, mode=0o777, link="/usr/local/sbin/kw-init")
add("etc/sudoers.d", kind=tarfile.DIRTYPE, mode=0o755)
add("etc/sudoers.d/kw-user", open(sudoers, "rb").read(), mode=0o440)
tout.close()
