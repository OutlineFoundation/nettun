# Lints for the GitHub Actions workflows, as a flake check: actionlint for syntax
# and expressions, zizmor for security (unpinned actions, credential persistence,
# template injection). zizmor runs offline, so audits that need the GitHub API are
# skipped here; they run in the `workflows` CI job.
{ pkgs, root }:
let
  src = pkgs.lib.fileset.toSource {
    inherit root;
    fileset = root + "/.github/workflows";
  };
in
pkgs.runCommand "nettun-workflows-lint"
  {
    nativeBuildInputs = [
      pkgs.actionlint
      pkgs.zizmor
    ];
  }
  ''
    cd ${src}
    echo "== actionlint"
    actionlint -color .github/workflows/*.yml
    echo "== zizmor"
    zizmor --offline --no-progress --persona pedantic .github/workflows
    mkdir -p $out
    echo ok > $out/workflows
  ''
