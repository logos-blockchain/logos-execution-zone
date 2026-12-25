{
  description = "Logos Execution Zone";

  inputs = {
    logos-nix.url = "github:logos-co/logos-nix";

    nixpkgs.follows = "logos-nix/nixpkgs";

    rust-overlay = {
      url = "github:oxalica/rust-overlay/b2ccad3b67335d368eef49ec48b9c8166858e73d";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    crane.url = "github:ipetkov/crane";

    # Must stay in sync with the lbc-* tags in logos-blockchain/Cargo.lock.
    logos-blockchain-circuits = {
      url = "github:logos-blockchain/logos-blockchain-circuits/2846ee7a4cfa24458bb8063412ab2e753b344d2f";
    };

    # Must stay in sync with the rust-rapidsnark rev in Cargo.lock.
    rust-rapidsnark = {
      url = "github:logos-blockchain/logos-blockchain-rust-rapidsnark/e91187f8ccb5bbfc7bb00dac88169112428da78f";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      logos-nix,
      rust-overlay,
      crane,
      logos-blockchain-circuits,
      rust-rapidsnark,
      ...
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
        "x86_64-windows"
      ];

      forAll = nixpkgs.lib.genAttrs systems;

      mkPkgs =
        system:
        import nixpkgs {
          inherit system;
          overlays = logos-nix.lib.nativeOverlays ++ [ rust-overlay.overlays.default ];
        };
    in
    {
      packages = forAll (
        system:
        let
          pkgs = mkPkgs system;
          rustToolchain = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
          craneLib = (crane.mkLib pkgs).overrideToolchain rustToolchain;
          src = ./.;
          lbc_dir = logos-blockchain-circuits.packages.${system}.default;

          # risc0 compiles its Metal (GPU) prover kernels by invoking
          # `xcrun metal` / `xcrun metallib`. Under nix, the darwin stdenv sets
          # DEVELOPER_DIR/SDKROOT to its own SDK, which makes `xcrun` look for
          # the `metal` tool in the wrong place and fail with
          #   error: cannot execute tool 'metal' due to missing Metal Toolchain
          # even when a working Metal Toolchain is installed. This wrapper, put
          # first in PATH, resolves metal/metallib from the Metal Toolchain
          # cryptex mount instead; with no cryptex it clears those two vars and
          # retries the old lookup. Every other xcrun call passes through with
          # the nix environment intact. (On recent macOS the Metal Toolchain is
          # a per-user component; `xcodebuild -downloadComponent MetalToolchain`
          # must have been run.)
          metalStub = pkgs.writeShellScriptBin "xcrun" ''
            orig=("$@")

            sdk=
            tool=
            args=()
            while [ $# -gt 0 ]; do
              case "$1" in
                --sdk) sdk=$2; shift 2 ;;
                metal|metallib)
                  if [ -z "$tool" ]; then tool=$1; else args+=("$1"); fi
                  shift
                  ;;
                *) args+=("$1"); shift ;;
              esac
            done

            # The mount is world-readable; only xcrun's lookup is per-user.
            if [ -n "$tool" ]; then
              for cand in /var/run/com.apple.security.cryptexd/mnt/*/Metal.xctoolchain/usr/bin/"$tool"; do
                [ -x "$cand" ] || continue
                if [ "$tool" = metal ] && [ -n "$sdk" ]; then
                  # Still under DEVELOPER_DIR, so nix's SDK; may fail, hence optional.
                  sysroot=$(/usr/bin/xcrun --sdk "$sdk" --show-sdk-path 2>/dev/null || true)
                  if [ -n "$sysroot" ]; then
                    exec "$cand" -isysroot "$sysroot" "''${args[@]}"
                  fi
                fi
                exec "$cand" "''${args[@]}"
              done

              # No cryptex: clear the nix SDK vars and retry the old lookup.
              unset DEVELOPER_DIR SDKROOT
              export xcrun_nocache=1
            fi

            exec /usr/bin/xcrun "''${orig[@]}"
          '';

          # What building risc0 needs.
          risc0Args = {
            nativeBuildInputs = [
              pkgs.pkg-config
              pkgs.clang
              pkgs.llvmPackages.libclang.lib
              pkgs.gnutar  # Required for crane's archive operations (macOS tar lacks --sort)
              pkgs.python3  # Required for correct builds now, as python is sandboxed in nix builds
            ];
            LIBCLANG_PATH = "${pkgs.llvmPackages.libclang.lib}/lib";
            # Provide a writable HOME so risc0-build-kernel can use its cache directory
            # (needed on macOS for Metal kernel compilation cache).
            # On macOS, put the metalStub xcrun wrapper first so `xcrun metal` /
            # `metallib` resolve the system Metal Toolchain (see metalStub above),
            # and append /usr/bin for the real xcrun it execs.
            # This requires running with --option sandbox false for Metal GPU support.
            preBuild = ''
              export HOME=$(mktemp -d)
            '' + pkgs.lib.optionalString pkgs.stdenv.isDarwin ''
              export PATH="${metalStub}/bin:$PATH:/usr/bin"
            '';
          };

          # What `era_builder --list` prints: Nix can't run it, as it needs the commits before it
          # builds anything.
          pastEras = builtins.fromJSON (builtins.readFile ./lez/eras/past_eras.json);

          # The library of a past era, built from its own commit, lockfile and toolchain like
          # `era_builder` does. A build script can't do it here, as builds have no network.
          mkEraLibrary =
            { id, commit, ... }:
            let
              eraSrc = builtins.fetchGit {
                url = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package.repository;
                rev = commit;
                shallow = true;
              };
              eraToolchain = pkgs.rust-bin.fromRustupToolchainFile "${eraSrc}/rust-toolchain.toml";
              prefix = pkgs.lib.optionalString (!pkgs.stdenv.hostPlatform.isWindows) "lib";
              suffix = pkgs.stdenv.hostPlatform.extensions.sharedLibrary;
            in
            ((crane.mkLib pkgs).overrideToolchain eraToolchain).buildPackage (
              risc0Args
              // {
                src = eraSrc;
                pname = "logos-execution-zone-era-${toString id}";
                version = builtins.substring 0 9 commit;
                cargoExtraArgs = "--locked -p era_lib --features prove";
                doCheck = false;
                doNotPostBuildInstallCargoBinaries = true;
                # The name `era_core` gives the library.
                installPhaseCommand = ''
                  install -D "target/''${CARGO_BUILD_TARGET:-}/release/${prefix}era_lib${suffix}" \
                    "$out/${prefix}era_${toString id}-${commit}${suffix}"
                '';
              }
            );

          pastErasPackage = pkgs.symlinkJoin {
            name = "logos-execution-zone-past-eras";
            paths = map mkEraLibrary pastEras;
          };

          commonArgs = risc0Args // {
            inherit src;
            buildInputs = [ pkgs.openssl pkgs.pcsclite ];
            # Logos blockchain related env vars
            LBC_ROOT_DIR = logos-blockchain-circuits.packages.${system}.default;
            RAPIDSNARK_LIB_DIR = rust-rapidsnark.packages.${system}.rapidsnark;
            # Where the build script finds the libraries of past eras, and the default place the
            # sequencer loads them from.
            LEZ_ERAS_DIR = pastErasPackage;
          };

          mkCoreFfi = extra: craneLib.buildPackage (
            commonArgs
            // {
              pname = "logos-execution-zone-core-ffi";
              version = "0.1.0";
              cargoExtraArgs = "-p core_ffi";
              postInstall = ''
                mkdir -p $out/include
                cp lez/core_ffi/core_ffi.h $out/include/
              ''
              + pkgs.lib.optionalString pkgs.stdenv.isDarwin ''
                install_name_tool -id @rpath/libcore_ffi.dylib $out/lib/libcore_ffi.dylib
              '';
            }
            // extra
          );
          coreFfiPackage = mkCoreFfi { };
          # In the build args, not overrideAttrs, so crane builds the deps with the same flags.
          coreFfiModuleBackendPackage = mkCoreFfi { RUSTFLAGS = "--cfg lez_module_backend"; };

        in
        {
          core = coreFfiPackage;
          core-module-backend = coreFfiModuleBackendPackage;
          default = coreFfiPackage;
          # For packages that copy `core` out of the Nix store: they ship these libraries too, and
          # give their directory as the `eras_dir` start option.
          past-eras = pastErasPackage;
        }
      );
      devShells = forAll (
        system:
        let
          pkgs = mkPkgs system;
          coreFfiPackage = self.packages.${system}.core;
          coreFfiShell = pkgs.mkShell {
            inputsFrom = [ coreFfiPackage ];
          };
        in
        {
          core = coreFfiShell;
          default = coreFfiShell;
        }
      );
    };
}
