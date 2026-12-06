{
  description = "realmspec — Keycloak-native DSL compiler targeting OpenTofu/Terraform HCL + LSP";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = f:
        nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs:
        let
          realmspec = pkgs.rustPlatform.buildRustPackage {
            pname = "realmspec";
            version = "0.3.0";
            src = self;

            cargoLock = {
              lockFile = ./Cargo.lock;
            };

            cargoBuildFlags = [ "-p" "realmspec-cli" ];
            doCheck = true;

            meta = with pkgs.lib; {
              description = "A Keycloak-native DSL compiler targeting OpenTofu/Terraform HCL, with built-in LSP";
              homepage = "https://github.com/Plawn/realmspec";
              license = licenses.mit;
              mainProgram = "realmspec";
            };
          };
        in
        {
          default = realmspec;
          inherit realmspec;
        });

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = "${self.packages.${pkgs.system}.realmspec}/bin/realmspec";
        };
      });

      overlays.default = final: prev: {
        realmspec = self.packages.${final.system}.realmspec;
      };

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            rustc
            cargo
            clippy
            rustfmt
            rust-analyzer
            cargo-llvm-cov
            cargo-mutants
            opentofu
            bun
            mdbook
            just
          ];
        };
      });
    };
}
