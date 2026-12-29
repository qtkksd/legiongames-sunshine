#!/usr/bin/env bash
# Publish/promote/rollback Sunshine Windows artifacts under /pkgs/sunshine.
#
# Compatible with the existing pkgs layout and manifest schema:
#   /pkgs/sunshine/commits/<sha7>/          legacy edge builds
#   /pkgs/sunshine/edge/latest              legacy edge pointer -> ../commits/<sha7>
#   /pkgs/sunshine/stg/commits/<sha7>/      staging builds
#   /pkgs/sunshine/stg/latest               staging pointer -> commits/<sha7>
#   /pkgs/sunshine/<tag>/                   production stable releases
#   /pkgs/sunshine/latest                   production stable pointer -> <tag>
#   /pkgs/sunshine/versions.json            stable release index
#
# All mutations are staged in temporary directories and atomically swapped.
# Production publish/promote/rollback restore the previous latest symlink (and
# previous release directory/index when overwritten) on failure. Callers must
# obtain Jenkins input approval before invoking the mutating production commands.
set -euo pipefail

BASE="${SUNSHINE_PKGS_BASE:-/pkgs/sunshine}"
PUBLIC_BASE="${SUNSHINE_PUBLIC_BASE:-https://pkgs.legiongames.ru/sunshine}"
EXE="Sunshine-Windows-AMD64-installer.exe"
ZIP="Sunshine-Windows-AMD64-portable.zip"
SOURCE_URL_DEFAULT="https://github.com/qtkksd/legiongames-sunshine.git"

log() { printf '%s\n' "$*"; }
die() {
  if [ "${ROLLBACK_ACTIVE:-0}" = "1" ]; then rollback_cleanup || true; fi
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

sha256_file() { sha256sum "$1" | cut -d' ' -f1; }
size_file() { stat -c %s "$1"; }
now_iso() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# Rollback state for atomic mutations.
ROLLBACK_ACTIVE=0
ROLLBACK_TMP=""
ROLLBACK_DEST=""
ROLLBACK_BACKUP=""
ROLLBACK_LINK=""
ROLLBACK_PREV=""
ROLLBACK_IDX=""
ROLLBACK_IDX_BACKUP=""
ROLLBACK_IDX_TMP=""

rollback_cleanup() {
  if [ "${ROLLBACK_ACTIVE:-0}" != "1" ]; then return 0; fi
  ROLLBACK_ACTIVE=0
  [ -n "$ROLLBACK_TMP" ] && rm -rf "$ROLLBACK_TMP" 2>/dev/null || true
  [ -n "$ROLLBACK_IDX_TMP" ] && rm -f "$ROLLBACK_IDX_TMP" 2>/dev/null || true
  if [ -n "$ROLLBACK_BACKUP" ] && [ -e "$ROLLBACK_BACKUP" ] && [ -n "$ROLLBACK_DEST" ]; then
    rm -rf "$ROLLBACK_DEST" 2>/dev/null || true
    mv "$ROLLBACK_BACKUP" "$ROLLBACK_DEST" 2>/dev/null || true
  fi
  if [ -n "$ROLLBACK_IDX_BACKUP" ] && [ -f "$ROLLBACK_IDX_BACKUP" ] && [ -n "$ROLLBACK_IDX" ]; then
    mv -f "$ROLLBACK_IDX_BACKUP" "$ROLLBACK_IDX" 2>/dev/null || true
  elif [ -n "$ROLLBACK_IDX_BACKUP" ] && [ -n "$ROLLBACK_IDX" ]; then
    rm -f "$ROLLBACK_IDX" 2>/dev/null || true
  fi
  if [ -n "$ROLLBACK_LINK" ]; then
    if [ -n "$ROLLBACK_PREV" ]; then
      set_symlink "$ROLLBACK_LINK" "$ROLLBACK_PREV" 2>/dev/null || true
    else
      rm -f "$ROLLBACK_LINK" 2>/dev/null || true
    fi
  fi
}

new_rollback_state() {
  ROLLBACK_ACTIVE=0
  ROLLBACK_TMP=""
  ROLLBACK_DEST=""
  ROLLBACK_BACKUP=""
  ROLLBACK_LINK=""
  ROLLBACK_PREV=""
  ROLLBACK_IDX=""
  ROLLBACK_IDX_BACKUP=""
  ROLLBACK_IDX_TMP=""
}

# Creates a manifest for a source directory. Arguments:
#   out manifest path, version, tag, commit short, commit full, describe,
#   build number, channel, asset URL base (without trailing slash), include_describe (0/1),
#   source dir
write_manifest() {
  local out="$1" version="$2" tag="$3" sha7="$4" full="$5" desc="$6"
  local build="$7" channel="$8" url_base="$9" include_desc="${10}" src="${11}"
  local h_exe sz_exe h_zip sz_zip url_exe url_zip ts assets
  [ -f "$src/$EXE" ] || die "missing $src/$EXE"
  h_exe=$(sha256_file "$src/$EXE")
  sz_exe=$(size_file "$src/$EXE")
  url_exe="${url_base}/${EXE}"
  ts=$(now_iso)

  assets=$(jq -n \
    --arg url "$url_exe" --arg h "$h_exe" --argjson sz "$sz_exe" \
    '{windows:{url:$url,sha256:$h,size:$sz}}')

  if [ -f "$src/$ZIP" ]; then
    h_zip=$(sha256_file "$src/$ZIP")
    sz_zip=$(size_file "$src/$ZIP")
    url_zip="${url_base}/${ZIP}"
    assets=$(jq -n --argjson a "$assets" \
      --arg url "$url_zip" --arg h "$h_zip" --argjson sz "$sz_zip" \
      '$a + {windows_portable:{url:$url,sha256:$h,size:$sz}}')
  fi

  jq -n \
    --arg version "$version" --arg tag "$tag" --arg commit "$sha7" \
    --arg commit_full "$full" --arg describe "$desc" \
    --argjson build "$build" --arg channel "$channel" \
    --arg min_supported "0.0.0" --arg released_at "$ts" \
    --argjson assets "$assets" --argjson include_desc "$include_desc" \
    '{version:$version,tag:$tag,commit:$commit,commit_full:$commit_full,
      build:$build,channel:$channel,min_supported:$min_supported,
      released_at:$released_at,assets:$assets}
     + (if $include_desc == 1 then {describe:$describe} else {} end)' > "$out"
}

# Copy release artifacts from src dir into dest dir (which must already exist).
copy_artifacts() {
  local src="$1" dest="$2"
  [ -f "$src/$EXE" ] || die "missing installer in $src"
  cp -f "$src/$EXE" "$dest/$EXE"
  if [ -f "$src/$ZIP" ]; then
    cp -f "$src/$ZIP" "$dest/$ZIP"
  fi
}

# Atomically point symlink link_path -> target (relative or absolute).
set_symlink() {
  local link="$1" target="$2"
  local dir base tmp
  dir=$(dirname "$link")
  base=$(basename "$link")
  mkdir -p "$dir"
  tmp=".${base}.new.$$"
  ln -sfn "$target" "$dir/$tmp"
  mv -T "$dir/$tmp" "$link"
}

# Atomically replace directory dest with tmp; save previous dir as backup.
swap_dir_begin() {
  local tmp="$1" dest="$2"
  ROLLBACK_TMP="$tmp"
  ROLLBACK_DEST="$dest"
  ROLLBACK_BACKUP=""
  mkdir -p "$(dirname "$dest")"
  if [ -e "$dest" ]; then
    ROLLBACK_BACKUP="${dest}.bak.$$"
    rm -rf "$ROLLBACK_BACKUP"
    mv "$dest" "$ROLLBACK_BACKUP"
  fi
  if ! mv "$tmp" "$dest"; then
    die "failed to move $tmp to $dest"
  fi
}

swap_dir_commit() {
  if [ -n "${ROLLBACK_BACKUP:-}" ]; then
    rm -rf "$ROLLBACK_BACKUP"
    ROLLBACK_BACKUP=""
  fi
}

publish_commit_channel() {
  local channel="$1" src="$2" dest="$3" url_base="$4" link="$5" link_target="$6" build="$7"
  local tag="${TAG:-}" exact="${EXACT:-}" desc="${DESC:-}"
  local full="${COMMIT:?COMMIT is required}" sha7="${SHORT:?SHORT is required}"
  [ -n "$sha7" ] || die "No commit SHA available."
  local ver_no_v="${tag#v}"
  if [ -z "$tag" ]; then
    tag="v0.0.0"
    ver_no_v="0.0.0"
  fi
  local tmp="${dest}.tmp.$$"
  rm -rf "$tmp"
  mkdir -p "$tmp"
  copy_artifacts "$src" "$tmp"
  write_manifest "$tmp/manifest.json" "$ver_no_v" "$tag" "$sha7" "$full" "$desc" \
    "$build" "$channel" "$url_base" 1 "$tmp"
  if [ -n "$exact" ]; then
    local m="$tmp/manifest.json"
    jq --arg exact "$exact" '. + {exact_tag:$exact}' "$m" > "$m.tmp" && mv "$m.tmp" "$m"
  fi
  printf '%s\n' "$sha7" > "$tmp/version"

  new_rollback_state
  ROLLBACK_ACTIVE=1
  trap 'rollback_cleanup' ERR
  local previous=""
  if [ -L "$link" ]; then previous=$(readlink "$link" || true); fi
  ROLLBACK_LINK="$link"
  ROLLBACK_PREV="$previous"
  swap_dir_begin "$tmp" "$dest"
  set_symlink "$link" "$link_target"
  ROLLBACK_ACTIVE=0
  trap - ERR
  swap_dir_commit
  log "Published ${channel} ${sha7}: version=${ver_no_v} tag=${tag} build=${build}"
}

cmd_publish_edge() {
  local src="${1:?artifacts dir required}"
  local build="${BUILD_NUMBER:-0}"
  local sha7="${SHORT:?}"
  publish_commit_channel "edge" "$src" "$BASE/commits/$sha7" \
    "$PUBLIC_BASE/commits/$sha7" "$BASE/edge/latest" "../commits/$sha7" "$build"
}

cmd_publish_stg() {
  local src="${1:?artifacts dir required}"
  local build="${BUILD_NUMBER:-0}"
  local sha7="${SHORT:?}"
  publish_commit_channel "staging" "$src" "$BASE/stg/commits/$sha7" \
    "$PUBLIC_BASE/stg/commits/$sha7" "$BASE/stg/latest" "commits/$sha7" "$build"
}

# Publish a stable release from a source artifact directory.
# Args: src_dir tag commit_short commit_full describe build
release_to_tag() {
  local src="$1" tag="$2" sha7="$3" full="$4" desc="$5" build="$6"
  case "$tag" in
    v[0-9]*) ;;
    *) die "invalid production tag: $tag" ;;
  esac
  local version="${tag#v}"
  local dest="$BASE/$tag"
  local tmp="${dest}.tmp.$$"
  rm -rf "$tmp"
  mkdir -p "$tmp"
  copy_artifacts "$src" "$tmp"
  write_manifest "$tmp/manifest.json" "$version" "$tag" "$sha7" "$full" "$desc" \
    "$build" "stable" "${PUBLIC_BASE}/${tag}" 0 "$tmp"
  printf '%s\n' "$sha7" > "$tmp/version"

  local link="$BASE/latest"
  local previous=""
  if [ -L "$link" ]; then previous=$(readlink "$link" || true); fi
  local idx="$BASE/versions.json"
  local idx_backup="" idx_tmp="${idx}.tmp.$$"
  if [ -f "$idx" ]; then
    idx_backup="${idx}.bak.$$"
    cp -f "$idx" "$idx_backup"
  fi
  local entry ts
  ts=$(jq -r '.released_at' "$tmp/manifest.json")
  entry=$(jq -n --arg ver "$version" --arg tag "$tag" --arg sha "$sha7" \
    --arg full "$full" --argjson build "$build" --arg ts "$ts" \
    '{version:$ver,tag:$tag,commit:$sha,commit_full:$full,build:$build,released_at:$ts}')
  if [ -f "$idx" ]; then
    jq --argjson e "$entry" 'map(select(.tag != $e.tag)) + [$e] | sort_by(.build)' "$idx" > "$idx_tmp"
  else
    jq -n --argjson e "$entry" '[$e]' > "$idx_tmp"
  fi

  new_rollback_state
  ROLLBACK_ACTIVE=1
  ROLLBACK_LINK="$link"
  ROLLBACK_PREV="$previous"
  ROLLBACK_IDX="$idx"
  ROLLBACK_IDX_BACKUP="$idx_backup"
  ROLLBACK_IDX_TMP="$idx_tmp"
  trap 'rollback_cleanup' ERR

  swap_dir_begin "$tmp" "$dest"
  mv -f "$idx_tmp" "$idx"
  ROLLBACK_IDX_TMP=""
  if [ -n "$idx_backup" ]; then rm -f "$idx_backup"; fi
  ROLLBACK_IDX_BACKUP=""
  set_symlink "$link" "$tag"
  ROLLBACK_ACTIVE=0
  trap - ERR
  swap_dir_commit
  log "Published stable ${tag} (commit ${sha7}) from ${src}"
  log "stable latest -> ${tag}"
}

# Collect tags from local repo and remote source (public https fallback).
collect_tags() {
  local out="$1"
  : > "$out"
  local repo_dir="${SUNSHINE_REPO_DIR:-$PWD}"
  if git -C "$repo_dir" rev-parse --git-dir >/dev/null 2>&1; then
    git -C "$repo_dir" for-each-ref --format='%(refname:short) %(objectname)' refs/tags 2>/dev/null \
      | awk '$1 ~ /^v[0-9]+\.[0-9]+\.[0-9]+/ {print $1" "$2}' >> "$out" || true
  fi
  local url="${SUNSHINE_SOURCE_URL:-}"
  if [ -z "$url" ] && git -C "$repo_dir" rev-parse --git-dir >/dev/null 2>&1; then
    url=$(git -C "$repo_dir" remote get-url origin 2>/dev/null || true)
  fi
  local u data
  for u in $url "$SOURCE_URL_DEFAULT"; do
    [ -n "$u" ] || continue
    if data=$(timeout 20 git ls-remote --tags --refs "$u" 'refs/tags/v*' 2>/dev/null); then
      printf '%s\n' "$data" | sed 's#refs/tags/##' \
        | awk '$1 ~ /^v[0-9]+\.[0-9]+\.[0-9]+/ {print $2" "$1}' >> "$out" || true
      break
    fi
  done
  awk '!seen[$1]++' "$out" > "$out.dedup" && mv "$out.dedup" "$out"
}

# Find a build directory for tag/full commit. Prints source dir.
find_source() {
  local tag="$1" full="$2"
  local sha7="${full:0:7}"
  local c mfull msha exact
  for c in "$BASE/stg/commits/$sha7" "$BASE/stg/$tag" \
           "$BASE/commits/$sha7" "$BASE/$tag"; do
    [ -f "$c/manifest.json" ] || continue
    [ -f "$c/$EXE" ] || continue
    mfull=$(jq -r '.commit_full // ""' "$c/manifest.json" 2>/dev/null || true)
    msha=$(jq -r '.commit // ""' "$c/manifest.json" 2>/dev/null || true)
    exact=$(jq -r '.exact_tag // ""' "$c/manifest.json" 2>/dev/null || true)
    if [ -n "$mfull" ] && [ "$mfull" != "$full" ]; then continue; fi
    if [ -n "$msha" ] && [ "$msha" != "$sha7" ]; then continue; fi
    if [ -n "$exact" ] && [ "$exact" != "$tag" ]; then continue; fi
    printf '%s\n' "$c"
    return 0
  done
  return 1
}

RESOLVE_TAGS=""
RESOLVE_CANDIDATES=""
resolve_promote_cleanup() {
  [ -n "${RESOLVE_TAGS:-}" ] && rm -f "$RESOLVE_TAGS" 2>/dev/null || true
  [ -n "${RESOLVE_CANDIDATES:-}" ] && rm -f "$RESOLVE_CANDIDATES" 2>/dev/null || true
  RESOLVE_TAGS=""
  RESOLVE_CANDIDATES=""
}

resolve_promote() {
  local want="${1:-}"
  RESOLVE_TAGS=$(mktemp)
  RESOLVE_CANDIDATES=$(mktemp)
  trap resolve_promote_cleanup EXIT
  local tags_file="$RESOLVE_TAGS" candidates="$RESOLVE_CANDIDATES"
  collect_tags "$tags_file"

  local tag full sha7 src line exact c
  if [ -n "$want" ]; then
    want="${want#v}"; want="v$want"
    case "$want" in
      v[0-9]*) ;;
      *) die "invalid tag: $want" ;;
    esac
    full=$(awk -v t="$want" '$1==t {print $2; exit}' "$tags_file")
    if [ -n "$full" ] && src=$(find_source "$want" "$full"); then
      sha7="${full:0:7}"
      printf '%s|%s|%s|%s\n' "$want" "$full" "$sha7" "$src"
      return 0
    fi
    for c in "$BASE"/stg/commits/*; do
      [ -f "$c/manifest.json" ] || continue
      exact=$(jq -r '.exact_tag // ""' "$c/manifest.json" 2>/dev/null || true)
      [ "$exact" = "$want" ] || continue
      full=$(jq -r '.commit_full // ""' "$c/manifest.json")
      sha7="${full:0:7}"
      [ -n "$full" ] || continue
      printf '%s|%s|%s|%s\n' "$want" "$full" "$sha7" "$c"
      return 0
    done
    if [ -f "$BASE/$want/manifest.json" ] && [ -f "$BASE/$want/$EXE" ]; then
      full=$(jq -r '.commit_full // ""' "$BASE/$want/manifest.json")
      sha7=$(jq -r '.commit // ""' "$BASE/$want/manifest.json")
      if [ -z "$sha7" ] && [ -f "$BASE/$want/version" ]; then sha7=$(cat "$BASE/$want/version"); fi
      [ -n "$sha7" ] || die "cannot resolve commit for $want"
      printf '%s|%s|%s|%s\n' "$want" "$full" "$sha7" "$BASE/$want"
      return 0
    fi
    return 1
  fi

  while read -r tag full; do
    [ -n "${tag:-}" ] || continue
    if src=$(find_source "$tag" "$full"); then
      sha7="${full:0:7}"
      printf '%s|%s|%s|%s\n' "$tag" "$full" "$sha7" "$src" >> "$candidates"
    fi
  done < "$tags_file"

  for c in "$BASE"/stg/commits/*; do
    [ -f "$c/manifest.json" ] || continue
    [ -f "$c/$EXE" ] || continue
    exact=$(jq -r '.exact_tag // ""' "$c/manifest.json" 2>/dev/null || true)
    case "$exact" in v[0-9]*) ;; *) continue ;; esac
    full=$(jq -r '.commit_full // ""' "$c/manifest.json")
    [ -n "$full" ] || continue
    sha7="${full:0:7}"
    printf '%s|%s|%s|%s\n' "$exact" "$full" "$sha7" "$c" >> "$candidates"
  done

  [ -s "$candidates" ] || return 1
  sort -t'|' -k1,1V "$candidates" | awk -F'|' '!seen[$1]++' | tail -n 1
}

cmd_publish_prod() {
  local src="${1:?artifacts dir required}"
  local tag="${2:?tag required}"
  local sha7="${3:?commit short required}"
  local full="${4:?commit full required}"
  local desc="${5:-}"
  local build="${6:-${BUILD_NUMBER:-0}}"
  release_to_tag "$src" "$tag" "$sha7" "$full" "$desc" "$build"
}

cmd_promote() {
  local want="${1:-}"
  local expected_src="${2:-}"
  local line tag full sha7 src build desc
  line=$(resolve_promote "$want") || die "no tagged artifacts available to promote"
  IFS='|' read -r tag full sha7 src <<< "$line"
  if [ -n "$expected_src" ] && [ "$expected_src" != "$src" ]; then
    die "source changed since approval: expected $expected_src, now $src"
  fi
  [ -n "$tag" ] || die "could not resolve tag"
  [ -f "$src/manifest.json" ] || die "missing manifest in $src"
  build=$(jq -r '.build // 0' "$src/manifest.json" 2>/dev/null || echo 0)
  case "$build" in ''|*[!0-9]*) build=0 ;; esac
  desc=$(jq -r '.describe // .tag // ""' "$src/manifest.json" 2>/dev/null || true)
  release_to_tag "$src" "$tag" "$sha7" "$full" "$desc" "$build"
}

validate_rollback_target() {
  local target="${1:?target tag required}"
  target="${target#v}"; target="v$target"
  local dest="$BASE/$target"
  [ -f "$dest/manifest.json" ] || die "target manifest not found: $dest/manifest.json"
  [ -f "$dest/$EXE" ] || die "target installer not found: $dest/$EXE"
  local key rel sha size actual_sha actual_size
  while IFS=$'\t' read -r key rel sha size; do
    [ -n "${rel:-}" ] || continue
    [ -f "$dest/$rel" ] || die "target asset missing: $dest/$rel"
    actual_sha=$(sha256_file "$dest/$rel")
    actual_size=$(size_file "$dest/$rel")
    [ "$actual_sha" = "$sha" ] || die "target asset sha256 mismatch: $dest/$rel"
    [ "$actual_size" = "$size" ] || die "target asset size mismatch: $dest/$rel"
  done < <(jq -r '.assets | to_entries[] | [.key, (.value.url | split("/") | last), .value.sha256, (.value.size|tostring)] | @tsv' "$dest/manifest.json")
  local link="$BASE/latest"
  local previous=""
  if [ -L "$link" ]; then previous=$(readlink "$link" || true); fi
  printf '%s|%s\n' "$previous" "$target"
}

cmd_validate_rollback() {
  local result previous target
  result=$(validate_rollback_target "${1:?target tag required}")
  IFS='|' read -r previous target <<< "$result"
  log "current latest: ${previous:-<none>}"
  log "rollback target: ${target}"
}

cmd_rollback() {
  local result previous target
  result=$(validate_rollback_target "${1:?target tag required}")
  IFS='|' read -r previous target <<< "$result"
  local link="$BASE/latest"
  if [ "$previous" = "$target" ]; then
    log "Sunshine latest already points to $target; nothing to do"
    return 0
  fi
  ROLLBACK_ACTIVE=1
  ROLLBACK_LINK="$link"
  ROLLBACK_PREV="$previous"
  trap 'rollback_cleanup' ERR
  set_symlink "$link" "$target"
  ROLLBACK_ACTIVE=0
  trap - ERR
  log "Rolled back Sunshine latest: ${previous:-<none>} -> ${target}"
}

usage() {
  cat >&2 <<EOF
Usage:
  $0 publish-edge <artifacts_dir>
  $0 publish-stg <artifacts_dir>
  $0 publish-prod <artifacts_dir> <tag> <commit_short> <commit_full> [describe] [build]
  $0 resolve-promote [tag]
  $0 promote [tag] [expected_source]
  $0 validate-rollback <target_tag>
  $0 rollback <target_tag>
Environment:
  SUNSHINE_PKGS_BASE (default /pkgs/sunshine)
  SUNSHINE_PUBLIC_BASE (default https://pkgs.legiongames.ru/sunshine)
  TAG EXACT DESC COMMIT SHORT BUILD_NUMBER (for publish-edge/publish-stg)
EOF
}

main() {
  local cmd="${1:-}"
  shift || true
  case "$cmd" in
    publish-edge) cmd_publish_edge "$@" ;;
    publish-stg) cmd_publish_stg "$@" ;;
    publish-prod) cmd_publish_prod "$@" ;;
    resolve-promote) resolve_promote "$@" ;;
    promote) cmd_promote "$@" ;;
    validate-rollback) cmd_validate_rollback "$@" ;;
    rollback) cmd_rollback "$@" ;;
    *) usage; exit 2 ;;
  esac
}

main "$@"
