# Local Jenkins pipelines (Sunshine)

The Jenkins controller runs on LXC 115 (label `controller`, Linux/Docker).
Windows packaging runs on VM400 (label `windows-msys2`, MSYS2 UCRT64). There are
no macOS jobs.

## Jobs and channels

| Jenkins job | Script | Channel | Output |
| --- | --- | --- | --- |
| `sunshine-stg` | `Jenkinsfile` | `stg` (inferred from `-stg`) | `/pkgs/sunshine/stg/commits/<sha7>/`, `/pkgs/sunshine/stg/latest` |
| `sunshine-prod` | `Jenkinsfile` | `prod` (inferred from `-prod`) | `/pkgs/sunshine/<tag>/`, `versions.json`, `/pkgs/sunshine/latest` |
| legacy `sunshine` | `Jenkinsfile` | `edge` (fallback when job name has no `-stg`/`-prod`) | `/pkgs/sunshine/commits/<sha7>/`, `/pkgs/sunshine/edge/latest` |
| `sunshine-promote` (manual) | `Jenkinsfile.promote` | promotes a tagged staged/legacy build to prod | prod layout above |
| `sunshine-release` (manual) | `Jenkinsfile.release` | promotes highest tagged release to prod | prod layout above |
| `sunshine-rollback` (manual) | `Jenkinsfile.rollback` | repoints `latest` to an existing release | validates manifest/checksums, swaps `latest` |

Explicit `CHANNEL` parameter overrides job-name inference. Stage/prod paths are
served publicly at `https://pkgs.legiongames.ru/sunshine/...`.

## Build and tests

`Jenkinsfile` always runs the MSYS2 UCRT64 build and test stages before any
publish path. The repo builds GoogleTest target `build/tests/test_sunshine.exe`
(`BUILD_TESTS` defaults ON). `tests/CMakeLists.txt` calls `enable_testing()` but
does not register any `add_test()` entries, so `ctest` would discover zero
tests; the pipeline runs `test_sunshine.exe --gtest_color=yes
--gtest_output=xml:../../artifacts/test_results.xml` directly, matching the
repository's GitHub Windows workflow. A failing test stops the pipeline before
packaging/publishing.

Windows packaging remains NSIS + portable ZIP (UCRT64, Ninja, CPack) on VM400.
Manifest schema is preserved (`version`, `tag`, `commit`, `commit_full`,
`build`, `channel`, `min_supported`, `released_at`, `assets.windows`,
`assets.windows_portable` when the ZIP exists); staging/edge manifests keep the
legacy `describe` field and add `exact_tag` when built on an exact tag so
promotion can verify the tag/commit match.

## Production safety

- `sunshine-prod` requires an exact `vX.Y.Z` tag and a manual Jenkins `input`
  approval inside the pipeline; build/test stages run before the approval.
- `Jenkinsfile.promote` / `Jenkinsfile.release` resolve the candidate first,
  then require manual `input` approval before mutating production.
- `Jenkinsfile.rollback` validates the target manifest and asset sha256/size
  before asking for manual approval; it only atomically repoints `latest` and
  leaves `versions.json` and newer release directories untouched.
- `scripts/ci/sunshine_pkgs.sh` stages every mutation in temp directories and
  atomically swaps them; on any failure after mutation starts it restores the
  previous release directory, `versions.json`, and `latest` symlink.
