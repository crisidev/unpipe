# The arm64 distro image: unkernel's own Debian (debian.erofs), from the
# GitHub release the SDK and the kernel's boot parts come from, pinned by
# the sha256 that release's distros.json gives it. The SDK would otherwise
# download it at run time (fetchDistro); here it is a build input like the
# rest. Inside, it names itself "debian" (/usr/lib/kw-distro).
{ fetchurl, releaseVersion }:
fetchurl {
  name = "debian-arm64-${releaseVersion}.erofs";
  url = "https://github.com/pithings/unkernel/releases/download/v${releaseVersion}/debian.erofs";
  sha256 = "15c80aff5089bf6cbcd82964bcecafa1bea5086aa526170bcbd4974b947cdf78";
}
