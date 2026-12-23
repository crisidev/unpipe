# unkernel's kernel, built from its pinned upstream with unpipe's kernel
# patches (kernel/patches/*.patch, GPL-2.0) on top: no fork.
#
# Upstream's kernel/build.sh fetches its inputs and keeps state in git
# checkouts; here each step is a derivation with the same pins:
#   lld     nixpkgs' lld 22.1.8 with unkernel's wasm-ld patches
#   kwemu   the aarch64 user-mode emulator (zig build, Zig 0.16)
#   kernel  Linux v7.3.8 + unkernel's series + ours: vmlinux and the
#           32-bit-memory vmlinux32.wasm the runtime loads
#   bundle  that kernel with the released bundle's base initramfs and data
#           disk template: what createKernel({ kernel }) takes. Distro
#           images stay the released ones.
# Two kernels from the same tree: the UP one (kernel, bundle) and the SMP one
# (kernelSmp, bundleSmp: kw_smp.config, kwemu with atomics), which unpipe
# runs on one CPU for what only SMP builds (cpuset: k3s). Neither bundle
# carries the UP->SMP patch.
{
  lib,
  stdenv,
  stdenvNoCC,
  fetchFromGitHub,
  fetchurl,
  runCommand,
  llvmPackages_22,
  zig_0_16,
  binaryen,
  nodejs_24,
  python3,
  flex,
  bison,
  bc,
  perl,
  gitMinimal,
  # Patches on top of unkernel's series, applied in order.
  patches ? [ ],
}:
let
  # The kernel and kwemu: unkernel's x86-exp branch (x86-64 and i386
  # programs as tasks of their own, beside arm64's), followed until it is
  # merged into main; nix/update-unkernel.sh moves this pin. That branch has
  # no release: the initramfs, the data disk template and the arm64 distro
  # image are npm's unkernel@${releaseVersion}, the release x86-exp branched
  # from (the fixtures check that they still boot together): the one
  # package-lock.json pins for the SDK, so the two never part.
  lock = (lib.importJSON ../package-lock.json).packages."node_modules/unkernel";
  releaseVersion = lock.version;
  rev = "0a4399e8169363cce59d614ca07ea321f95cc79e";
  version = "${releaseVersion}-x86exp-${builtins.substring 0 7 rev}";
  src = fetchFromGitHub {
    owner = "pithings";
    repo = "unkernel";
    inherit rev;
    hash = "sha256-F5M5G87kRwntGbuOPmcTlP8J3imTIx/saognm2LvR6I=";
  };
  # kernel/build.sh: LINUX_BASE 5c986616994475d0e5f56f22dfddd2fadcd2c07b = v7.3.8.
  linuxSrc = fetchurl {
    url = "https://cdn.kernel.org/pub/linux/kernel/v7.x/linux-7.3.8.tar.xz";
    hash = "sha256-kuEY837JlxuyD5EUTMWQf6xK94mfYBCWgc4kYuDiLuw=";
  };
  released = fetchurl {
    url = lock.resolved;
    hash = lock.integrity;
  };

  llvm = llvmPackages_22;

  lld = llvm.lld.overrideAttrs (old: {
    pname = "lld-unkernel";
    # The patches are against the monorepo (a/lld/wasm/...); the source root is lld/.
    postPatch = (old.postPatch or "") + ''
      for p in ${src}/kernel/patches/llvm/*.patch; do
        patch -p2 < "$p"
      done
    '';
    doCheck = false;
  });

  mkKwemu = smp: stdenvNoCC.mkDerivation {
    pname = if smp then "kwemu-smp" else "kwemu";
    inherit version src;
    nativeBuildInputs = [ zig_0_16 ];
    dontConfigure = true;
    dontInstall = true;
    # Wasm objects and test ELFs: nothing to strip or patch.
    dontFixup = true;
    buildPhase = ''
      runHook preBuild
      export ZIG_GLOBAL_CACHE_DIR=$TMPDIR/zig-global ZIG_LOCAL_CACHE_DIR=$TMPDIR/zig-local
      zig build -Dkwemu-jit=true ${lib.optionalString smp "-Dkwemu-atomics=true"} --prefix $out
      runHook postBuild
    '';
  };

  # The REAL_LLVM directory the Kbuild wrapper (kernel/tools/fake-llvm) execs.
  toolchain = runCommand "unkernel-toolchain" { } ''
    mkdir -p $out
    ln -s ${llvm.clang-unwrapped}/bin/clang $out/clang
    for t in llvm-ar llvm-nm llvm-objcopy llvm-objdump llvm-ranlib llvm-readelf llvm-strip; do
      ln -s ${llvm.llvm}/bin/$t $out/$t
    done
    ln -s ${lld}/bin/wasm-ld $out/wasm-ld
  '';

  # The wasm-opt that lowers the kernel to 32-bit memory. Up to 133 its -O2
  # deletes every atomic.fence (WebAssembly/binaryen#9379), which leaves the
  # SMP kernel no memory barriers; nixpkgs has 133. Its own tests are long,
  # and the kernel's fences are checked below.
  binaryen' =
    if lib.versionAtLeast binaryen.version "134" then
      binaryen
    else
      binaryen.overrideAttrs {
        version = "134.a";
        src = fetchFromGitHub {
          owner = "WebAssembly";
          repo = "binaryen";
          rev = "version_134.a";
          hash = "sha256-ilO9KIoYZH95rt6CZeh2CVG7MTcseTwb29MkeuHsaQs=";
        };
        doCheck = false;
      };

  # The banner's build "number" (kernel/build.sh: a hash of what went into
  # the kernel; a snapshot is matched against it).
  buildId = builtins.substring 0 12 (
    builtins.hashString "sha256" (lib.concatStringsSep "\n" ([ rev binaryen'.version ] ++ map builtins.readFile patches))
  );

  kwemu = mkKwemu false;
  kwemuSmp = mkKwemu true;

  mkKernel = smp: stdenv.mkDerivation {
    pname = if smp then "unkernel-kernel-smp" else "unkernel-kernel";
    inherit version;
    src = linuxSrc;
    nativeBuildInputs = [
      python3
      flex
      bison
      bc
      perl
      gitMinimal
    ];
    hardeningDisable = [ "all" ];
    patchPhase = ''
      runHook prePatch
      while read -r p; do
        git apply --whitespace=nowarn "${src}/kernel/patches/linux/$p"
      done < ${src}/kernel/patches/linux/series
      ${lib.concatMapStrings (p: "git apply --whitespace=nowarn ${p}\n") patches}
      # kernel/build.sh: include/kw_emu.h is the emulator contract's source of truth.
      cp ${src}/include/kw_emu.h arch/wasm/include/asm/kw_emu.h
      cp -a ${src}/kernel/tools/fake-llvm $TMPDIR/fake-llvm
      chmod -R u+w $TMPDIR/fake-llvm
      patchShebangs $TMPDIR/fake-llvm
      patchShebangs scripts
      runHook postPatch
    '';
    configurePhase = ''
      runHook preConfigure
      # HOSTLDFLAGS: with LLVM= Kbuild links host tools with lld unless told otherwise.
      makeFlags=(O=$PWD/out ARCH=wasm LLVM=$TMPDIR/fake-llvm/ REAL_LLVM=${toolchain}/
        CROSS_COMPILE=wasm64-unknown-unknown- HOSTCC=gcc HOSTLDFLAGS=-fuse-ld=bfd KWEMU=${if smp then kwemuSmp else kwemu}/lib/libkwemu.a)
      export KBUILD_BUILD_USER=unkernel KBUILD_BUILD_HOST=unkernel
      export KBUILD_BUILD_VERSION=${buildId}
      export KBUILD_BUILD_TIMESTAMP="Thu Dec 11 01:36:46 UTC 2026"
      # The SMP kernel: kw_smp.config's set (cpuset among it), ours over it.
      make "''${makeFlags[@]}" kw_defconfig ${lib.optionalString smp "kw_smp.config"} kw_unpipe.config
      # Kconfig drops an option whose dependencies are not met without a word
      # (and an option turned off must stay off).
      grep -E '^(CONFIG_|# CONFIG_[A-Z0-9_]+ is not set$)' arch/wasm/configs/kw_unpipe.config | while read -r opt; do
        grep -qx "$opt" out/.config || { echo "kw_unpipe.config: $opt did not take" >&2; exit 1; }
      done
      runHook postConfigure
    '';
    buildPhase = ''
      runHook preBuild
      make "''${makeFlags[@]}" -j$NIX_BUILD_CORES vmlinux
      ${binaryen'}/bin/wasm-opt out/vmlinux -g --memory64-lowering --table64-lowering -O2 -o out/vmlinux32.wasm
      ${lib.optionalString smp ''
        # The memory barriers must survive the lowering: about 2,800 of them.
        fences=$(${binaryen'}/bin/wasm-dis --all-features out/vmlinux32.wasm | grep -c 'atomic\.fence' || true)
        echo "vmlinux32.wasm: $fences atomic.fence"
        [ "$fences" -ge 2000 ] || { echo "wasm-opt dropped the SMP kernel's fences" >&2; exit 1; }
      ''}
      runHook postBuild
    '';
    installPhase = ''
      runHook preInstall
      mkdir -p $out
      cp out/vmlinux out/vmlinux32.wasm out/.config $out/
      runHook postInstall
    '';
  };

  kernel = mkKernel false;
  kernelSmp = mkKernel true;

  # What we boot. Its build steps stay reachable for debugging:
  # nix build .#kernel.vmlinux, .#kernel.kwemu, .#kernel.lld.
  mkBundle = smp: runCommand "unkernel-bundle${lib.optionalString smp "-smp"}-${version}" {
    nativeBuildInputs = [ nodejs_24 ];
    passthru = {
      vmlinux = if smp then kernelSmp else kernel;
      kwemu = if smp then kwemuSmp else kwemu;
      inherit lld;
    };
  } ''
    mkdir parts $out
    tar xzf ${released} package/dist/unkernel.wasm
    node ${./bundle-parts.mjs} package/dist/unkernel.wasm parts
    node ${src}/kernel/tools/bundle.mjs ${if smp then kernelSmp else kernel}/vmlinux32.wasm parts/base.cpio -o $out/unkernel.wasm \
      --cmdline "$(cat parts/cmdline)" --no-gzip --datadisk parts/kwdata.kwsparse.gz
  '';
  bundle = mkBundle false;
  bundleSmp = mkBundle true;
in
{
  inherit
    src
    releaseVersion
    lld
    kwemu
    kernel
    bundle
    kernelSmp
    bundleSmp
    ;
}
