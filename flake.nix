{
  description = "unpipe: see what an install script does before you pipe it to sh";

  inputs = {
    flake-utils.url = "github:numtide/flake-utils";
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    naersk = {
      url = "github:nix-community/naersk";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    fenix = {
      url = "github:nix-community/fenix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    nix2container = {
      url = "github:nlewo/nix2container";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      flake-utils,
      nixpkgs,
      naersk,
      fenix,
      nix2container,
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs { inherit system; };
        lib = pkgs.lib;
        inherit (pkgs.stdenv.hostPlatform) isLinux;
        # unkernel needs Node >= 24.20 (JSPI).
        nodejs = pkgs.nodejs_24;
        version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package.version;

        # unkernel built from its pinned upstream with our kernel patches on
        # top (kernel/unkernel.nix). Only the files git tracks are seen.
        kernelPatches =
          let
            dir = ./kernel/patches;
          in
          if builtins.pathExists dir then
            map (n: dir + "/${n}") (
              builtins.sort builtins.lessThan (
                builtins.filter (lib.hasSuffix ".patch") (builtins.attrNames (builtins.readDir dir))
              )
            )
          else
            [ ];
        unkernel = pkgs.callPackage ./kernel/unkernel.nix { patches = kernelPatches; };
        # The machines a script can run on (packages/core/src/distro.ts).
        machines = lib.cartesianProduct {
          distro = [
            "debian"
            "ubuntu"
            "fedora"
          ];
          arch = [
            "amd64"
            "arm64"
          ];
        };
        # The distro images createKernel({ distro }) boots: DISTRO-ARCH.erofs.
        images = pkgs.linkFarm "unpipe-images" (
          map (m: {
            name = "${m.distro}-${m.arch}.erofs";
            path = pkgs.callPackage ./images/distro.nix (m // { unkernelSrc = unkernel.src; });
          }) machines
        );
        # The packages the base setup installs in each, once
        # packages/dev/src/lock-packages.ts has pinned them: DISTRO-ARCH/.
        packages = pkgs.linkFarm "unpipe-packages" (
          map (m: {
            name = "${m.distro}-${m.arch}";
            path = pkgs.callPackage ./images/packages.nix m;
          }) (builtins.filter (m: builtins.pathExists (./images + "/packages-${m.distro}-${m.arch}.json")) machines)
        );

        # The Rust workspace (crates/): static musl binaries on Linux, so the
        # CLI runs on any distribution and the server's image holds one file.
        # The compiler is fenix's stable toolchain with the musl target added
        # (pkgsStatic would build LLVM and rustc from source); ring's C and the
        # link go through nixpkgs' musl gcc, which the binary cache has.
        muslTarget = "${pkgs.stdenv.hostPlatform.parsed.cpu.name}-unknown-linux-musl";
        muslCc = pkgs.pkgsStatic.stdenv.cc;
        fenixPkgs = fenix.packages.${system};
        toolchain = fenixPkgs.combine (
          [
            fenixPkgs.stable.cargo
            fenixPkgs.stable.rustc
            fenixPkgs.stable.clippy
          ]
          ++ lib.optionals isLinux [
            fenixPkgs.targets.${muslTarget}.stable.rust-std
            fenixPkgs.targets.${macTarget}.stable.rust-std
          ]
        );
        macTarget = "aarch64-apple-darwin";
        naersk' = pkgs.callPackage naersk {
          cargo = toolchain;
          rustc = toolchain;
          clippy = toolchain;
        };
        targetEnv = lib.optionalAttrs isLinux (
          let
            t = lib.toUpper (builtins.replaceStrings [ "-" ] [ "_" ] muslTarget);
            cc = "${muslCc}/bin/${muslCc.targetPrefix}cc";
          in
          {
            CARGO_BUILD_TARGET = muslTarget;
            "CARGO_TARGET_${t}_LINKER" = cc;
            "CC_${builtins.replaceStrings [ "-" ] [ "_" ] muslTarget}" = cc;
            CARGO_BUILD_RUSTFLAGS = "-C target-feature=+crt-static";
          }
        );
        rustPackage =
          args:
          naersk'.buildPackage (
            targetEnv
            // {
              inherit version;
              src = rustSrc;
            }
            // args
          );
        rustSrc = lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions [
            ./Cargo.toml
            ./Cargo.lock
            ./crates
          ];
        };
        crate =
          name: bin:
          rustPackage {
            inherit name;
            pname = name;
            cargoBuildOptions =
              o:
              o
              ++ [
                "-p"
                name
              ];
            meta.mainProgram = bin;
          };
        # `curl x | unpipe`: the client, with its local Wisp proxy. macOS has
        # no static linking (libSystem is always dynamic): a library Nix
        # linked from the store (libiconv) is pointed at the copy macOS ships
        # in /usr/lib, and the build fails if the binary still names the store.
        cli = (crate "unpipe" "unpipe").overrideAttrs (
          old:
          lib.optionalAttrs pkgs.stdenv.hostPlatform.isDarwin {
            postFixup = (old.postFixup or "") + ''
              bin=$out/bin/unpipe
              for lib in $(otool -L "$bin" | awk 'NR > 1 && $1 ~ "^/nix/store/" { print $1 }'); do
                install_name_tool -change "$lib" "/usr/lib/$(basename "$lib")" "$bin"
              done
              # The change voids the ad-hoc signature arm64 macOS requires.
              ${pkgs.darwin.sigtool}/bin/codesign -f -s - "$bin"
              if otool -L "$bin" | tail -n +2 | grep -v -E '^\s+(/usr/lib/|/System/)'; then
                echo "unpipe links libraries outside /usr/lib and /System" >&2
                exit 1
              fi
            '';
          }
        );
        # The CLI for Apple silicon, cross-built on Linux: GitHub's macOS
        # runners queue for hours, and nixpkgs builds nothing for Intel Macs.
        # The CLI needs nothing of macOS but libSystem, which zig carries (no
        # Apple SDK); zig's linker signs it ad hoc, as arm64 macOS requires.
        # Its tests run on Linux only.
        cli-macos-arm64 = naersk'.buildPackage {
          inherit version;
          src = rustSrc;
          name = "unpipe-macos-arm64";
          pname = "unpipe-macos-arm64";
          nativeBuildInputs = [
            pkgs.cargo-zigbuild
            pkgs.zig
          ];
          CARGO_BUILD_TARGET = macTarget;
          cargoBuildOptions =
            o:
            o
            ++ [
              "-p"
              "unpipe"
            ];
          cargoBuild = _: "cargo $cargo_options zigbuild $cargo_build_options >> $cargo_build_output_json";
          # zig and cargo-zigbuild keep caches under HOME.
          preBuild = ''
            export HOME=$TMPDIR XDG_CACHE_HOME=$TMPDIR/cache ZIG_GLOBAL_CACHE_DIR=$TMPDIR/zig ZIG_LOCAL_CACHE_DIR=$TMPDIR/zig-local
          '';
          # Linux's strip and patchelf know nothing of Mach-O: the binary stays as zig wrote it.
          dontStrip = true;
          dontPatchELF = true;
          dontFixup = true;
          # What macOS has (libSystem, and the iconv std names): anything else
          # would not be there on a Mac.
          postInstall = ''
            if ${pkgs.llvmPackages.llvm}/bin/llvm-otool -L $out/bin/unpipe | tail -n +2 | grep -v -E '^\s+(/usr/lib/|/System/)'; then
              echo "unpipe links libraries outside /usr/lib and /System" >&2
              exit 1
            fi
          '';
          meta.mainProgram = "unpipe";
        };
        # unpipe.crisidev.org: the page, its files, shared reports, the proxy (off by default).
        server = crate "unpipe-server" "unpipe-server";

        # The npm workspace (packages/), its dependencies from package-lock.json.
        npmSrc = lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions [
            ./package.json
            ./package-lock.json
            ./tsconfig.json
            ./packages
            ./testdata
          ];
        };
        # From the manifests only: with the sources in it, every edit would
        # build the machines (files, below) again.
        npmDeps = pkgs.importNpmLock {
          npmRoot = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              ./package.json
              ./package-lock.json
              (lib.fileset.fileFilter (f: f.name == "package.json") ./packages)
            ];
          };
        };
        npmPackage =
          args:
          pkgs.buildNpmPackage (
            {
              inherit version nodejs npmDeps;
              src = npmSrc;
              npmConfigHook = pkgs.importNpmLock.npmConfigHook;
              dontNpmBuild = true;
            }
            // args
          );
        # The page, bundled, with the unkernel SDK under /sdk/ (no machines:
        # those need the network to set up, outside the sandbox).
        site = npmPackage {
          pname = "unpipe-site";
          # Files for a browser: no shebangs to patch (the SDK's cli.mjs would
          # pull Node into the server's image), and nothing may refer to Node.
          dontFixup = true;
          disallowedReferences = [ nodejs ];
          buildPhase = ''
            runHook preBuild
            UNPIPE_WEB_OUT=$PWD/out node packages/web/build.ts --site
            runHook postBuild
          '';
          installPhase = ''
            runHook preInstall
            cp -r out/site $out
            runHook postInstall
          '';
        };

        # What builds the machines, and no more: the page, the findings and the
        # tests change often, and six machines take a quarter of an hour. An
        # import from outside this set fails the build.
        filesSrc = lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.difference (lib.fileset.unions [
            ./package.json
            ./package-lock.json
            ./tsconfig.json
            (lib.fileset.fileFilter (f: f.name == "package.json" || f.name == "tsconfig.json") ./packages)
            ./packages/core/src
            ./packages/dev/src
            ./packages/web/build.ts
          ]) (lib.fileset.unions [
            ./packages/core/src/findings
            ./packages/core/src/report.ts
            ./packages/dev/src/cli.ts
            ./packages/dev/src/lock-packages.ts
          ]);
        };

        # What CI keeps between runs (ci.yml): what is slow to make and no
        # binary cache has. All else in the store is a download away.
        ci-cache = pkgs.linkFarm "unpipe-ci-cache" (
          {
            kernel = unkernel.bundleSmp;
            inherit
              images
              packages
              files
              toolchain
              # Small, and a release's tag builds the same commit again.
              cli
              server
              site
              ;
          }
          // lib.concatMapAttrs (name: drv: lib.listToAttrs (lib.imap0 (i: d: lib.nameValuePair "${name}-deps-${toString i}" d) (drv.builtDependencies or [ ]))) (
            {
              inherit cli server;
              inherit (self.checks.${system}) rust-tests rust-clippy;
            }
            // lib.optionalAttrs isLinux { inherit cli-macos-arm64; }
          )
          // lib.optionalAttrs isLinux { inherit cli-macos-arm64; }
        );

        # What the page boots, under /files/: our kernel (the SMP one, for any
        # number of CPUs) and, per distribution and architecture, the distro,
        # the saved machine with the default CPUs and memory, and the base the
        # page boots other choices from (packages/web/build.ts): our image made
        # from the pinned packages, booted, set up and saved, all without the
        # network.
        files = npmPackage {
          pname = "unpipe-files";
          src = filesSrc;
          nativeBuildInputs = [ pkgs.erofs-utils ];
          UNPIPE_KERNEL = "${unkernel.bundleSmp}/unkernel.wasm";
          UNPIPE_IMAGES = images;
          UNPIPE_PACKAGES = packages;
          buildPhase = ''
            runHook preBuild
            export HOME=$TMPDIR XDG_CACHE_HOME=$TMPDIR/cache
            UNPIPE_WEB_OUT=$PWD/out node packages/web/build.ts --files
            runHook postBuild
          '';
          installPhase = ''
            runHook preInstall
            cp -r out/files $out
            runHook postInstall
          '';
          dontFixup = true;
          disallowedReferences = [ nodejs ];
        };

        # The server's image, built for the system it is built on (CI builds
        # amd64 and arm64 natively and joins them in one tag). The machines
        # are a layer of their own: a new server leaves it as it was. Shared
        # reports live under /data (a volume).
        n2c = nix2container.packages.${system}.nix2container;
        container = n2c.buildImage {
          name = "docker.io/crisidev/unpipe";
          tag = version;
          # The machines first: they change least, and are most of the image.
          layers = [ (n2c.buildLayer { deps = [ files ]; }) ];
          config = {
            entrypoint = [ (lib.getExe server) ];
            env = [
              "UNPIPE_LISTEN=0.0.0.0:8080"
              "UNPIPE_SITE=${site}"
              "UNPIPE_FILES=${files}"
              "UNPIPE_REPORTS=/data/reports"
            ];
            exposedPorts."8080/tcp" = { };
            user = "65534:65534";
          };
        };
      in
      {
        packages = {
          default = cli;
          inherit
            cli
            server
            site
            files
            ;
          # What we boot: our patched kernel bundled with unkernel's
          # initramfs and data disk template (createKernel({ kernel })). Its
          # build steps: .#kernel.vmlinux, .#kernel.kwemu, .#kernel.lld.
          kernel = unkernel.bundle;
          # The same with the SMP kernel (more than one CPU).
          kernel-smp = unkernel.bundleSmp;
          inherit
            images
            packages
            ;
          # What CI joins the images with (pinned by flake.lock, like the rest).
          inherit (pkgs) regclient;
        }
        // lib.optionalAttrs isLinux { inherit container cli-macos-arm64 ci-cache; };

        apps.default = flake-utils.lib.mkApp { drv = cli; };

        # `nix flake check`: what CI runs. No kernel, no machines.
        checks = {
          inherit cli server site;
        }
        // lib.optionalAttrs isLinux { inherit cli-macos-arm64; }
        // {
          # The workspace's tests, run with cargo-nextest.
          rust-tests = rustPackage {
            pname = "unpipe-rs-tests";
            nativeBuildInputs = [ pkgs.cargo-nextest ];
            doCheck = true;
            # The server's tests listen on 127.0.0.1, which the macOS sandbox
            # refuses unless asked.
            __darwinAllowLocalNetworking = true;
            # In the build sandbox nextest says only "test run failed" (on
            # macOS, where it failed): then cargo test runs them again, which
            # names each failure and prints its output.
            cargoTestCommands = _: [
              "cargo nextest run --workspace --all-features --cargo-profile release --no-fail-fast --no-tests=pass >&2 || { cargo test --workspace --all-features --release --no-fail-fast >&2; exit 1; }"
            ];
          };
          # naersk passes -D warnings already.
          rust-clippy = rustPackage {
            pname = "unpipe-rs-clippy";
            mode = "clippy";
            cargoBuildOptions =
              o:
              o
              ++ [
                "--workspace"
                "--all-targets"
                "--all-features"
              ];
          };
          ts-test = npmPackage {
            pname = "unpipe-ts-tests";
            buildPhase = ''
              runHook preBuild
              npm run check
              npm test
              runHook postBuild
            '';
            installPhase = "touch $out";
          };
        };

        # `nix develop` / direnv.
        devShells.default = pkgs.mkShell (
          {
            # The kernel and the distro images the dev CLI and the page's build
            # use, straight from the store (packages/dev/src/vm.ts). The SMP
            # kernel: machines have 1, 2 or 4 CPUs (engine.ts CPU_PRESETS).
            UNPIPE_KERNEL = "${unkernel.bundleSmp}/unkernel.wasm";
            UNPIPE_IMAGES = images;
            UNPIPE_PACKAGES = packages;
            packages = [
              nodejs
              pkgs.typescript-language-server
              # mkfs.erofs: our image (packages/dev/src/vm.ts ensureImage).
              pkgs.erofs-utils
            ];
          }
        );
      }
    );
}
