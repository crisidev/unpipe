# The x86-64 distro image, debianamd64.erofs (it names itself "debianamd64"
# inside, /usr/lib/kw-distro: where its upper layer lives on the data disk):
# what createKernel({ distro })
# takes in place of unkernel's arm64 Debian image (which has no amd64
# build). debian:trixie-slim's amd64 layer, pinned by digest, made bootable
# by images/debian-x86_64-tree.py; the base setup (packages/core/src/guest.ts) installs
# systemd, sudo and the rest in the machine itself. The kernel runs its
# programs as x86-64 tasks (unkernel's x86-exp).
{
  runCommand,
  dockerTools,
  erofs-utils,
  python3,
  # unkernel's source: its Debian image's kw-init and sudoers.
  unkernelSrc,
}:
let
  digest = "sha256:110eb7328fd5fe79e6ffe98b9049db1d444f645f6978f5b3575aefdf998d4dea";
  layer = dockerTools.pullImage {
    imageName = "debian";
    imageDigest = digest;
    hash = "sha256-AswE/+EAaV46nX1Agwa2fXMSipa24RO1y6JxpiuPq+0=";
    finalImageName = "debian";
    finalImageTag = "trixie-slim";
    os = "linux";
    arch = "amd64";
  };
  imageId = "debianamd64-trixie-${builtins.substring 7 12 digest}";
in
runCommand "debian-x86_64-${builtins.substring 7 12 digest}" { nativeBuildInputs = [ python3 erofs-utils ]; } ''
  mkdir $out
  python3 -I ${./debian-x86_64-tree.py} ${layer} \
    ${unkernelSrc}/guest/distro/debian/rootfs/usr/local/sbin/kw-init \
    ${unkernelSrc}/guest/distro/debian/rootfs/etc/sudoers.d/kw-user \
    ${imageId} tree.tar
  mkfs.erofs --quiet --tar=f -L kwroot -U 6b77726f-6f74-616d-6436-340000000000 -T 1765411006 \
    $out/debianamd64.erofs tree.tar
''
