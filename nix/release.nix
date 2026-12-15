# The binary from the latest GitHub release; the release workflow updates release.json.
{
  lib,
  stdenvNoCC,
  fetchurl,
}:

let
  release = lib.importJSON ./release.json;
in
stdenvNoCC.mkDerivation {
  pname = "james";
  inherit (release) version;

  src = fetchurl {
    url = "https://github.com/ceritium/james/releases/download/v${release.version}/james-darwin-arm64.tar.gz";
    inherit (release) sha256;
  };
  sourceRoot = ".";

  installPhase = ''
    runHook preInstall
    install -Dm555 james $out/bin/james
    $out/bin/james skill-install --dir skills
    install -Dm444 skills/james/SKILL.md $out/share/james/skill/SKILL.md
    runHook postInstall
  '';

  # Stripping would break the signature, and with it the hardened runtime.
  dontFixup = true;

  meta = {
    description = "Lends 1Password secrets to coding agents, approved with Touch ID";
    homepage = "https://github.com/ceritium/james";
    license = lib.licenses.mit;
    platforms = [ "aarch64-darwin" ];
    sourceProvenance = [ lib.sourceTypes.binaryNativeCode ];
    mainProgram = "james";
  };
}
