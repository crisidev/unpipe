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
      in
      {
        # `nix develop` / direnv. packages.default (buildNpmPackage, for
        # `nix run github:crisidev/unpipe`) comes once the CLI has a build.
        devShells.default = pkgs.mkShell {
          packages = [
            nodejs
            pkgs.typescript-language-server
          ];
        };
      }
    );
}
