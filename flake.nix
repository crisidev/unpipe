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
        # top (nix/unkernel.nix). Only the files git tracks are seen.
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
        unkernel = pkgs.callPackage ./nix/unkernel.nix { patches = kernelPatches; };
      in
      {
        packages = {
          # The kernel bundle for createKernel({ kernel }).
          unkernel = unkernel.bundle;
          unkernel-kernel = unkernel.kernel;
          unkernel-smp = unkernel.bundleSmp;
          unkernel-kwemu = unkernel.kwemu;
          unkernel-lld = unkernel.lld;
          # The x86-64 distro image (createKernel({ distro })).
          debianamd64 = pkgs.callPackage ./nix/debianamd64.nix { unkernelSrc = unkernel.src; };
        };

        # `nix develop` / direnv. packages.default (buildNpmPackage, for
        # `nix run github:crisidev/unpipe`) comes once the CLI has a build.
        devShells.default = pkgs.mkShell {
          packages = [
            nodejs
            pkgs.typescript-language-server
            # mkfs.erofs: our image (src/vm.ts ensureImage).
            pkgs.erofs-utils
          ];
        };
      }
    );
}
