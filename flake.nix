{
  description = "Vulnesis CLI for vulnerability management";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        version = "0.2.10";
      in
      {
        packages = {
          vulnesis = pkgs.buildGoModule {
            pname = "vulnesis";
            inherit version;
            src = ./.;

            # To update: run `nix build` — the error message will show the correct hash.
            vendorHash = pkgs.lib.fakeHash;

            ldflags = [
              "-s"
              "-w"
              "-X github.com/vulnesis/cli/cmd.version=${version}"
              "-X github.com/vulnesis/cli/cmd.commit=${self.shortRev or "dirty"}"
              "-X github.com/vulnesis/cli/cmd.buildDate=1970-01-01T00:00:00Z"
            ];

            postInstall = ''
              mv $out/bin/cli $out/bin/vulnesis
            '';

            meta = with pkgs.lib; {
              description = "Vulnesis CLI for vulnerability management";
              homepage = "https://github.com/Vulnesis/cli";
              license = licenses.mit;
              mainProgram = "vulnesis";
            };
          };

          default = self.packages.${system}.vulnesis;
        };

        apps = {
          vulnesis = flake-utils.lib.mkApp {
            drv = self.packages.${system}.vulnesis;
          };
          default = self.apps.${system}.vulnesis;
        };

        devShells.default = pkgs.mkShell {
          buildInputs = with pkgs; [
            go
            gopls
            gotools
          ];
        };
      }
    );
}
