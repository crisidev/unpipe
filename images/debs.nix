# The .deb files the base setup installs (packages/core/src/guest.ts
# BASE_PACKAGES), for one architecture: those images/debs-ARCH.json pins
# (packages/dev/src/lock-debs.ts writes it, from snapshot.debian.org),
# fetched by their sha256 into one directory. The machine installs them
# offline, so the image builds without the network.
{
  lib,
  fetchurl,
  linkFarm,
  arch,
}:
let
  lock = lib.importJSON (./. + "/debs-${arch}.json");
in
linkFarm "debs-${arch}-${lock.snapshot}" (
  map (d: {
    inherit (d) name;
    path = fetchurl {
      inherit (d) url;
      sha256 = d.sha256;
    };
  }) lock.debs
)
