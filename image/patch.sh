#!/usr/bin/env bash
# Patches images in Harbor without rebuilding them (Trivy + Copacetic).
#
# Flow: scan -> patch -> push to a temporary candidate tag -> scan again
#       -> if it improved, tag it <tag>-patched-N -> delete candidate tags
#
# The source tag is never changed.
set -euo pipefail

CONFIG=${CONFIG:-/config/config.json}
WORK=${WORK:-/work}
CANDIDATE_SUFFIX=copa-candidate

log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }
cfg() { jq -r "$1" "$CONFIG"; }

HOST=$(cfg .harbor.host)
DRY_RUN=$(cfg .dryRun)
TIMEOUT=$(cfg .patchTimeout)
DB_REPO=$(cfg '.trivyDbRepository // ""')
BUILDKIT_ADDR=${BUILDKIT_ADDR:-unix:///run/buildkit/buildkitd.sock}
RESULTS=$WORK/results.jsonl

mkdir -p "$WORK/tmp" "$WORK/scan"
export TMPDIR=$WORK/tmp HOME=$WORK TRIVY_CACHE_DIR=$WORK/trivy
: > "$RESULTS"

# The extra CA is added to the system CAs, it does not replace them.
if [ -n "${EXTRA_CA_FILE:-}" ]; then
  cat /etc/ssl/certs/ca-certificates.crt "$EXTRA_CA_FILE" > "$WORK/ca.crt"
  export SSL_CERT_FILE=$WORK/ca.crt CURL_CA_BUNDLE=$WORK/ca.crt
fi

# The Harbor API, copa and trivy share one docker config. The password never appears in argv.
CURL_AUTH=$WORK/curlrc
(
  umask 077
  jq -er --arg h "$HOST" '
    .auths[$h] // .auths["https://" + $h] // error("no entry for \($h) in the docker config")
    | (if .auth then (.auth | @base64d) else "\(.username):\(.password)" end)
    | "user = " + tojson' "$DOCKER_CONFIG/config.json" > "$CURL_AUTH"
)

# api METHOD PATH [JSON] -> prints the body. Returns 0 on success, 4 if not found, 1 otherwise.
api() {
  local method=$1 path=$2 body=${3:-} code out
  out=$(mktemp "$WORK/tmp/api.XXXXXX")
  local args=(-sS -K "$CURL_AUTH" -X "$method" -o "$out" -w '%{http_code}')
  [ -z "$body" ] || args+=(-H 'Content-Type: application/json' -d "$body")
  code=$(curl "${args[@]}" "https://$HOST/api/v2.0$path") || code=000
  case "$code" in
    2??) cat "$out"; rm -f "$out" ;;
    404) rm -f "$out"; return 4 ;;
    *)   log "ERROR: Harbor $method $path -> HTTP $code: $(head -c 300 "$out")"; rm -f "$out"; return 1 ;;
  esac
}

# "project/a/b" -> API path. Harbor wants "/" in repository names encoded twice.
repo_path() {
  local project=${1%%/*} name=${1#*/}
  printf '/projects/%s/repositories/%s' "$project" "${name//\//%252F}"
}

# Every tag in the repository: [{name, pushed}]
list_tags() {
  local base page=1 body count
  base=$(repo_path "$1")
  local pages=()
  while :; do
    body=$(api GET "$base/artifacts?with_tag=true&page_size=100&page=$page") || return 1
    count=$(jq length <<<"$body") || return 1
    pages+=("$body")
    [ "$count" -eq 100 ] || break
    page=$((page + 1))
  done
  printf '%s\n' "${pages[@]}" | jq -cs '
    [.[][] | select(.type == "IMAGE") | .push_time as $p | .tags[]?
     | {name, pushed: (.push_time // $p)}]'
}

# Scans each configured platform into its own report.
scan() {
  local ref=$1 dir=$2 platform
  rm -rf "$dir"; mkdir -p "$dir"
  while read -r platform; do
    trivy image --quiet --image-src remote --platform "$platform" \
      --scanners vuln --pkg-types os --ignore-unfixed --skip-db-update \
      --format json --output "$dir/${platform//\//-}.json" "$ref" || return 1
  done < <(cfg '.platforms[]')
}

# Number of vulnerabilities that have a fix, in the selected severities.
count_fixable() {
  jq -s --slurpfile c "$CONFIG" '
    [.[] | .Metadata.ImageConfig.architecture as $arch
     | .Results[]? | .Vulnerabilities[]?
     | select((.FixedVersion // "") != "")
     | select(.Severity as $s | $c[0].severities | index($s))
     | [$arch, .VulnerabilityID, .PkgName]] | unique | length' "$1"/*.json
}

# For multi-arch images copa also creates tags like <candidate>-amd64; delete them all.
delete_candidates() {
  local repo=$1 candidate=$2 tags tag rc=0
  tags=$(list_tags "$repo") || return 1
  while read -r tag; do
    [ -n "$tag" ] || continue
    api DELETE "$(repo_path "$repo")/artifacts/$tag/tags/$tag" >/dev/null || rc=1
  done < <(jq -r --arg c "$candidate" \
    '.[].name | select(. == $c or startswith($c + "-"))' <<<"$tags")
  return "$rc"
}

result() { # repo tag status before after new_tag
  jq -cn --arg repo "$1" --arg tag "$2" --arg status "$3" \
    --arg before "$4" --arg after "$5" --arg new "$6" \
    '{repo: $repo, tag: $tag, status: $status, before: $before, after: $after, newTag: $new}' >> "$RESULTS"
  log "$1:$2 -> $3 (fixable: ${4:--} -> ${5:--}) ${6:-}"
}

# Called from an "if", so set -e has no effect here: check every step explicitly.
process_tag() {
  local repo=$1 tag=$2 tags=$3
  local base last current before after next candidate info digest reports rc
  base=$(repo_path "$repo")
  candidate="$tag-$CANDIDATE_SUFFIX"

  last=$(jq -r --arg p "$tag-patched-" '
    [.[].name | select(startswith($p)) | ltrimstr($p)
     | select(test("^[0-9]+$")) | tonumber] | max // 0' <<<"$tags") || return 1
  current=$tag
  [ "$last" -eq 0 ] || current="$tag-patched-$last"

  scan "$HOST/$repo:$current" "$WORK/scan/current" || return 1
  before=$(count_fixable "$WORK/scan/current") || return 1
  if [ "$before" -eq 0 ]; then
    result "$repo" "$tag" clean 0 "" "$current"
    return 0
  fi
  if [ "$DRY_RUN" = true ]; then
    result "$repo" "$tag" would-patch "$before" "" ""
    return 0
  fi

  # Always patch from the original image, so patch layers do not pile up.
  reports=$WORK/scan/current
  if [ "$current" != "$tag" ]; then
    reports=$WORK/scan/source
    scan "$HOST/$repo:$tag" "$reports" || return 1
  fi

  delete_candidates "$repo" "$candidate" || return 1
  copa patch --image "$HOST/$repo:$tag" --report "$reports" --tag "$candidate" \
    --push --addr "$BUILDKIT_ADDR" --timeout "$TIMEOUT" --progress plain >&2 || return 1

  # When copa finds no updates it exits 0 without pushing anything.
  rc=0
  info=$(api GET "$base/artifacts/$candidate") || rc=$?
  if [ "$rc" -eq 4 ]; then
    result "$repo" "$tag" no-update "$before" "" ""
    return 0
  fi
  [ "$rc" -eq 0 ] || return 1
  digest=$(jq -er .digest <<<"$info") || return 1

  # Scan the digest, not the tag: the final tag goes to exactly the image that was verified.
  scan "$HOST/$repo@$digest" "$WORK/scan/candidate" || return 1
  after=$(count_fixable "$WORK/scan/candidate") || return 1
  if [ "$after" -ge "$before" ]; then
    delete_candidates "$repo" "$candidate" || return 1
    result "$repo" "$tag" not-improved "$before" "$after" ""
    return 0
  fi

  next="$tag-patched-$((last + 1))"
  api POST "$base/artifacts/$digest/tags" "$(jq -cn --arg n "$next" '{name: $n}')" >/dev/null || return 1
  result "$repo" "$tag" patched "$before" "$after" "$next"
  delete_candidates "$repo" "$candidate" || log "WARNING: could not delete the candidate tags of $repo"
}

process_repo() {
  local image=$1 repo tags selected tag
  repo=$(jq -r .repository <<<"$image")
  tags=$(list_tags "$repo") || { result "$repo" "*" failed "" "" ""; return 0; }
  selected=$(jq -r --argjson i "$image" --arg c "-$CANDIDATE_SUFFIX" '
    [.[] | select(.name | test($i.tagPattern))
     | select(.name | (test("-patched-[0-9]+$") or contains($c)) | not)]
    | sort_by(.pushed) | reverse | .[:($i.maxTags // 1)][].name' <<<"$tags") \
    || { result "$repo" "*" failed "" "" ""; return 0; }
  if [ -z "$selected" ]; then
    result "$repo" "*" no-matching-tag "" "" ""
    return 0
  fi
  while read -r tag; do
    if ! process_tag "$repo" "$tag" "$tags" </dev/null; then
      result "$repo" "$tag" failed "" "" ""
    fi
  done <<<"$selected"
}

log "Downloading the Trivy database"
db_args=(--download-db-only)
[ -z "$DB_REPO" ] || db_args+=(--db-repository "$DB_REPO")
trivy image --quiet "${db_args[@]}"

while read -r image; do
  process_repo "$image" </dev/null
done < <(jq -c '.images[]' "$CONFIG")

log "Summary"
jq -s . "$RESULTS"

# A ready-to-run Helm command for each patched image. Never run automatically.
jq -rs --slurpfile c "$CONFIG" '
  .[] | select(.status == "patched") as $r
  | $c[0].images[] | select(.repository == $r.repo) | .helm // empty
  | "helm upgrade \(.release) \(.chart) --version \(.version) -n \(.namespace) --reuse-values"
    + " --set-string \(.tagKey // "image.tag")=\($r.newTag) --atomic --timeout 5m   # \($r.repo):\($r.tag)"
' "$RESULTS"

if jq -es 'any(.[]; .status == "failed")' "$RESULTS" >/dev/null; then
  log "At least one image could not be processed"
  exit 1
fi
