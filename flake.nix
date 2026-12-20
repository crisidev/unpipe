{
  description = "unpipe: see what an install script does before you pipe it to sh";

  inputs = {
    flake-utils.url = "github:numtide/flake-utils";
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  };

  outputs =
    {
      self,
      flake-utils,
      nixpkgs,
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs { inherit system; };
        # unkernel needs Node >= 24.20 (JSPI).
        nodejs = pkgs.nodejs_24;
        # unkernel built from its pinned upstream with our kernel patches on
        # top (kernel/unkernel.nix). Only the files git tracks are seen.
        kernelPatches =
          let
            dir = ./kernel/patches;
          in
          if builtins.pathExists dir then
            map (n: dir + "/${n}") (
              builtins.sort builtins.lessThan (
                builtins.filter (pkgs.lib.hasSuffix ".patch") (builtins.attrNames (builtins.readDir dir))
              )
            )
          else
            [ ];
        unkernel = pkgs.callPackage ./kernel/unkernel.nix { patches = kernelPatches; };
        # The distro images createKernel({ distro }) boots, one per architecture.
        image-amd64 = pkgs.callPackage ./images/debian.nix { unkernelSrc = unkernel.src; arch = "amd64"; };
        image-arm64 = pkgs.callPackage ./images/debian.nix { unkernelSrc = unkernel.src; arch = "arm64"; };
      in
      {
        packages = {
          # What we boot: our patched kernel bundled with unkernel's
          # initramfs and data disk template (createKernel({ kernel })). Its
          # build steps: .#kernel.vmlinux, .#kernel.kwemu, .#kernel.lld.
          kernel = unkernel.bundle;
          # The same with the SMP kernel (more than one CPU).
          kernel-smp = unkernel.bundleSmp;
          inherit image-amd64 image-arm64;
        };

        # `nix develop` / direnv. packages.default (buildNpmPackage, for
        # `nix run github:crisidev/unpipe`) comes once the CLI has a build.
        devShells.default = pkgs.mkShell {
          # The kernel and the x86-64 image the dev CLI and the page's build
          # use, straight from the store (packages/dev/src/vm.ts).
          UNPIPE_KERNEL = "${unkernel.bundle}/unkernel.wasm";
          UNPIPE_IMAGE_AMD64 = "${image-amd64}/debianamd64.erofs";
          UNPIPE_IMAGE_ARM64 = "${image-arm64}/debianarm64.erofs";
          packages = [
            nodejs
            pkgs.typescript-language-server
            # mkfs.erofs: our image (packages/dev/src/vm.ts ensureImage).
            pkgs.erofs-utils
          ];
        };
      }
    );
}
