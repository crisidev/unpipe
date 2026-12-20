# A distro image for createKernel({ distro }): debian:trixie-slim's layer
# for one architecture, pinned by digest (both from the same multi-arch
# index, so the two machines start from the same Debian), made bootable by
# images/debian-tree.py. The base setup (packages/core/src/guest.ts)
# installs systemd, sudo and the rest in the machine itself. On x86_64 the
# kernel runs its programs as x86-64 tasks (unkernel's x86-exp). arch is
# Debian's name for it: amd64 or arm64.
#
# Inside, an image names itself (/usr/lib/kw-distro): where its upper layer
# lives on the data disk.
{
  runCommand,
  dockerTools,
  erofs-utils,
  python3,
  # unkernel's source: its Debian image's kw-init and sudoers.
  unkernelSrc,
  arch,
}:
let
  pin =
    {
      amd64 = {
        digest = "sha256:110eb7328fd5fe79e6ffe98b9049db1d444f645f6978f5b3575aefdf998d4dea";
        hash = "sha256-AswE/+EAaV46nX1Agwa2fXMSipa24RO1y6JxpiuPq+0=";
        name = "debianamd64";
        # "kwroot" "amd64", as unkernel's images
        uuid = "6b77726f-6f74-616d-6436-340000000000";
      };
      arm64 = {
        digest = "sha256:ce37a7687975666b0c8a9df65d81d466f03c8bc7296f4e1d36ecc5e4a592e0e7";
        hash = "sha256-DsnZE32yab1O2W7Uc4cmGtghlxLc6670UJbh+GB9i9M=";
        name = "debianarm64";
        # "kwroot" "arm64"
        uuid = "6b77726f-6f74-6172-6d36-340000000000";
      };
    }
    .${arch};
  layer = dockerTools.pullImage {
    imageName = "debian";
    imageDigest = pin.digest;
    inherit (pin) hash;
    finalImageName = "debian";
    finalImageTag = "trixie-slim";
    os = "linux";
    inherit arch;
  };
  short = builtins.substring 7 12 pin.digest;
  imageId = "${pin.name}-trixie-${short}";
in
runCommand "debian-${arch}-${short}" { nativeBuildInputs = [ python3 erofs-utils ]; } ''
  mkdir $out
  python3 -I ${./debian-tree.py} ${layer} \
    ${unkernelSrc}/guest/distro/debian/rootfs/usr/local/sbin/kw-init \
    ${unkernelSrc}/guest/distro/debian/rootfs/etc/sudoers.d/kw-user \
    ${pin.name} ${imageId} tree.tar
  mkfs.erofs --quiet --tar=f -L kwroot -U ${pin.uuid} -T 1765411006 \
    $out/${pin.name}.erofs tree.tar
''
