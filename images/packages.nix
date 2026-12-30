# The packages the base setup installs (packages/core/src/distro.ts), for one
# distribution and architecture: those images/packages-DISTRO-ARCH.json pins
# (packages/dev/src/lock-packages.ts writes it, from the distribution's
# archive), fetched by their sha256 into one directory. The machine installs
# them offline, so the image builds without the network.
{
  lib,
  fetchurl,
  linkFarm,
  distro,
  arch,
}:
let
  lock = lib.importJSON (./. + "/packages-${distro}-${arch}.json");
in
linkFarm "packages-${distro}-${arch}-${lock.snapshot}" (
  map (p: {
    inherit (p) name;
    path = fetchurl {
      # A package's name can hold what a store path cannot (~, ^).
      name = lib.strings.sanitizeDerivationName p.name;
      # Fedora moves a release there when its support ends.
      urls = lib.unique [
        p.url
        (lib.replaceStrings
          [ "https://dl.fedoraproject.org/pub/fedora/" ]
          [ "https://archives.fedoraproject.org/pub/archive/fedora/" ]
          p.url
        )
      ];
      inherit (p) sha256;
    };
  }) lock.packages
)
