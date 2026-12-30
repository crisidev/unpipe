# A distro image for createKernel({ distro }): a distribution's official
# container image for one architecture, pinned by digest (both architectures
# from the same multi-arch index), made bootable by images/tree.py. The base
# setup (packages/core/src/guest.ts) installs systemd, sudo and the rest in
# the machine itself. On x86_64 the kernel runs its programs as x86-64 tasks
# (unkernel's x86-exp). arch is Nix's and Debian's name for it: amd64 or arm64.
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
  distro,
  arch,
}:
let
  pin =
    {
      debian = {
        tag = "trixie-slim";
        amd64 = {
          digest = "sha256:110eb7328fd5fe79e6ffe98b9049db1d444f645f6978f5b3575aefdf998d4dea";
          hash = "sha256-AswE/+EAaV46nX1Agwa2fXMSipa24RO1y6JxpiuPq+0=";
        };
        arm64 = {
          digest = "sha256:ce37a7687975666b0c8a9df65d81d466f03c8bc7296f4e1d36ecc5e4a592e0e7";
          hash = "sha256-DsnZE32yab1O2W7Uc4cmGtghlxLc6670UJbh+GB9i9M=";
        };
      };
      ubuntu = {
        tag = "26.04";
        amd64 = {
          digest = "sha256:59ece4bf6b7ecc5850550e13c2703fd252715fa4b0108bddb402651f68274c4c";
          hash = "sha256-HswXlSm1UpF/68UU3RQpDy8ZxrgoQq955Y7hwhLHBgM=";
        };
        arm64 = {
          digest = "sha256:342e1ed93443c2aa3cc044a6aea80973526c163f0944115564890a18de7d2ace";
          hash = "sha256-/Gbzeephy63CxqWIrNvuyHQKpgGmFjJgPNrgivzlDKk=";
        };
      };
      fedora = {
        tag = "45";
        amd64 = {
          digest = "sha256:53d138f25f6738257c78553d51369b662efc0e0eb1cd1556a2fe0ad5a115be88";
          hash = "sha256-kljf3GEsv6ykw0Yfj5dkMLl2hYRWzs9n3KPxG9dOsCo=";
        };
        arm64 = {
          digest = "sha256:1f8c03c8f5e54a976e653197ebc6e675b4b990be5bcfb4b05cfc776808b5e7b3";
          hash = "sha256-E4YtdrJbkbI3DB+8VaZ6aMhERMc7+L7oNMy+/IuPjFc=";
        };
      };
    }
    .${distro};
  inherit (pin.${arch}) digest hash;
  image = dockerTools.pullImage {
    imageName = distro;
    imageDigest = digest;
    inherit hash;
    finalImageName = distro;
    finalImageTag = pin.tag;
    os = "linux";
    inherit arch;
  };
  short = builtins.substring 7 12 digest;
  name = "${distro}${arch}";
  imageId = "${name}-${pin.tag}-${short}";
in
runCommand "${distro}-${arch}-${short}.erofs" { nativeBuildInputs = [ python3 erofs-utils ]; } ''
  python3 -I ${./tree.py} ${image} \
    ${unkernelSrc}/guest/distro/debian/rootfs/usr/local/sbin/kw-init \
    ${unkernelSrc}/guest/distro/debian/rootfs/etc/sudoers.d/kw-user \
    ${name} ${imageId} tree.tar
  mkfs.erofs --quiet --tar=f -L kwroot -U ${builtins.substring 7 8 digest}-0000-4000-8000-000000000000 \
    -T 1765411006 $out tree.tar
''
