{
  description = "Dead-simple web server and reverse proxy";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      supportedSystems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.clangStdenv.mkDerivation {
            pname = "nae";
            version = nixpkgs.lib.removeSuffix "\n" (builtins.readFile ./VERSION);
            src = ./.;

            nativeBuildInputs = [
              pkgs.gnumake
              pkgs.pkg-config
            ];

            buildInputs = [
              pkgs.openssl
              pkgs.nghttp2
            ];

            makeFlags = [ "CC=clang++" ];
            installFlags = [ "PREFIX=$(out)" ];

            meta = with pkgs.lib; {
              description = "Dead-simple web server and reverse proxy";
              homepage = "https://github.com/sameepkat/nae";
              license = licenses.mit;
              platforms = platforms.linux;
              mainProgram = "nae";
            };
          };
          nae = self.packages.${system}.default;
        });

      apps = forAllSystems (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.default}/bin/nae";
        };
      });

      devShells = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShell {
            packages = [
              pkgs.clang
              pkgs.gnumake
              pkgs.pkg-config
              pkgs.openssl
              pkgs.nghttp2
            ];
          };
        });
    };
}
