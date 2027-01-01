#!/usr/bin/env bash
# Tests the decision logic of patch.sh against a fake Harbor, Trivy and Copa. Needs bash and jq.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ $# -eq 0 ]; then
  logs=$(mktemp -d); pids=(); rc=0
  for g in patch status failure; do bash tests/run.sh "$g" > "$logs/$g" 2>&1 & pids+=($!); done
  for p in "${pids[@]}"; do wait "$p" || rc=1; done
  cat "$logs"/*; rm -rf "$logs"
  [ "$rc" -eq 0 ] && echo "All tests passed"; exit "$rc"
fi
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/docker"
# -b: keeps jq on Windows from adding CR to line endings
printf '#!/usr/bin/env bash\nexec "%s" -b "$@"\n' "$(command -v jq)" > "$T/bin/jq"
export T PATH="$T/bin:$PATH" DOCKER_CONFIG="$T/docker" CONFIG="$T/config.json" WORK="$T/work"

# State: $T/tags has "repo tag digest" lines, $T/vulns has "digest count" lines
cat > "$T/bin/curl" <<'S'
#!/usr/bin/env bash
while [ $# -gt 0 ]; do case "$1" in
  -X) m=$2; shift;; -o) o=$2; shift;; -d) d=$2; shift;; -K|-w|-H) shift;; https://*) u=$1;; esac; shift; done
p=${u#*/projects/}; proj=${p%%/*}; p=${p#*/repositories/}; r=$proj/${p%%/*}; r=${r//%252F//}
a=${p#*/artifacts}; echo "$m $r $a" >> "$T/calls"
code=200; : > "$o"
case "$m $a" in
  "GET ?"*) [ "$r" != broken/repo ] || { printf 500; exit; }
    n=0; echo '[' > "$o"; while read -r repo t g; do [ "$repo" = "$r" ] || continue; n=$((n+1))
      [ $n = 1 ] || echo , >> "$o"
      echo "{\"type\":\"IMAGE\",\"digest\":\"$g\",\"push_time\":\"2026-01-0$n\",\"tags\":[{\"name\":\"$t\"}]}" >> "$o"
    done < "$T/tags"; echo ']' >> "$o";;
  "GET /"*) g=$(awk -v r="$r" -v t="${a#/}" '$1==r&&$2==t{print $3}' "$T/tags")
    if [ -n "$g" ]; then echo "{\"digest\":\"$g\"}" > "$o"; else code=404; fi;;
  "POST "*) g=${a#/}; g=${g%/tags}; echo "$r $(jq -r .name <<<"$d") $g" >> "$T/tags"; code=201;;
  "DELETE "*) t=${a##*/}; awk -v r="$r" -v t="$t" '!($1==r&&$2==t)' "$T/tags" > "$T/x"; mv "$T/x" "$T/tags";;
esac
printf %s "$code"
S
cat > "$T/bin/trivy" <<'S'
#!/usr/bin/env bash
for ref; do :; done
while [ $# -gt 0 ]; do case "$1" in --output) o=$2;; --download-db-only) exit 0;; esac; shift; done
ref=${ref#harbor.test/}
case "$ref" in *@*) g=${ref#*@};; *) g=$(awk -v r="${ref%:*}" -v t="${ref##*:}" '$1==r&&$2==t{print $3}' "$T/tags");; esac
n=$(awk -v g="$g" '$1==g{n=$2} END{print n}' "$T/vulns"); [ -n "$n" ] || exit 1
jq -n --argjson n "$n" '{Metadata:{ImageConfig:{architecture:"amd64"}},Results:[{Vulnerabilities:
  ([range($n)|{VulnerabilityID:"CVE-\(.)",PkgName:"p",Severity:"HIGH",FixedVersion:"2"}]
   + [{VulnerabilityID:"CVE-L",PkgName:"p",Severity:"LOW",FixedVersion:"2"},
      {VulnerabilityID:"CVE-N",PkgName:"p",Severity:"CRITICAL"}])}]}' > "$o"
S
cat > "$T/bin/copa" <<'S'
#!/usr/bin/env bash
while [ $# -gt 0 ]; do case "$1" in --image) i=$2;; --tag) t=$2;; esac; shift; done
echo "copa $i" >> "$T/calls"; r=${i#harbor.test/}; r=${r%:*}
case "$r" in
  app/noupdate) exit 0;;
  app/fail) exit 1;;
  app/same) echo "sha256:new-$r 3" >> "$T/vulns";;
  *) echo "sha256:new-$r 1" >> "$T/vulns";;
esac
echo "$r $t sha256:new-$r" >> "$T/tags"; echo "$r $t-amd64 sha256:child" >> "$T/tags"
S
chmod +x "$T/bin/"*

printf '{"auths":{"harbor.test":{"auth":"%s"}}}' "$(printf 'robot$p:se"c' | base64)" > "$DOCKER_CONFIG/config.json"
setup() { # dryRun repo...
  rm -rf "$WORK"; mkdir -p "$WORK"; : > "$T/calls"
  local dry=$1; shift
  printf '%s\n' "$@" | jq -Rn --argjson dry "$dry" '{harbor:{host:"harbor.test"},dryRun:$dry,patchTimeout:"5m",
    platforms:["linux/amd64"],severities:["CRITICAL","HIGH"],images:[inputs|{repository:.,
    tagPattern:"^[0-9.]+$",maxTags:1,helm:{release:"r",chart:"oci://c",version:"1.0.0",namespace:"n"}}]}' > "$CONFIG"
}
run() { RC=0; bash image/patch.sh > "$T/out" 2> "$T/err" || RC=$?; }
status() { jq -rs --arg r "$1" '.[]|select(.repo==$r)|.status' "$WORK/results.jsonl"; }
has() { grep -qF -- "$2" "$T/$1"; }
ok() { local name=$1; shift; if "$@"; then echo "ok   $name"; else echo "FAIL $name"; cat "$T/err"; exit 1; fi; }
no() { ! "$@"; }
eq() { [ "$1" = "$2" ]; }

reset() {
  printf '%s\n' "app/alt/api 1.0 sha256:old" "app/alt/api 1.1 sha256:src" "app/alt/api dev sha256:dev" \
    "app/clean 1.0 sha256:clean" "app/noupdate 1.0 sha256:src" "app/fail 1.0 sha256:src" "app/same 1.0 sha256:src" > "$T/tags"
  printf '%s\n' "sha256:src 3" "sha256:old 3" "sha256:clean 0" > "$T/vulns"
}

case "$1" in
patch)
reset; setup true app/alt/api; run
ok "dry run only reports" eq "$RC $(status app/alt/api)" "0 would-patch"
ok "dry run never runs copa or writes to Harbor" no grep -qE '^(copa|POST|DELETE)' "$T/calls"

setup false app/alt/api; run
ok "the newest tag is patched" eq "$RC $(status app/alt/api)" "0 patched"
ok "the verified digest gets the final tag" has tags "app/alt/api 1.1-patched-1 sha256:new-app/alt/api"
ok "candidate tags are deleted, including per-arch ones" no has tags candidate
ok "the source tag does not change" has tags "app/alt/api 1.1 sha256:src"
ok "a helm command is printed" has out "--set-string image.tag=1.1-patched-1 --atomic"
ok "a quote in the password is escaped in the curl config" has work/curlrc 'user = "robot$p:se\"c"'

setup false app/alt/api; run
ok "a second patch without improvement gets no tag" eq "$(status app/alt/api)" not-improved
ok "re-patching starts from the original image" has calls "copa harbor.test/app/alt/api:1.1"

sed -i 's|^sha256:new-app/alt/api .*||' "$T/vulns"; echo "sha256:new-app/alt/api 0" >> "$T/vulns"
setup false app/alt/api; run
ok "a clean patched image is not patched again" eq "$(status app/alt/api)" clean

;;
status)
reset; setup false app/clean app/noupdate app/same; run
ok "low severity and unfixable CVEs do not count" eq "$(status app/clean)" clean
ok "copa finds no updates" eq "$(status app/noupdate)" no-update
ok "a patch that does not improve is not published" eq "$(status app/same)" not-improved
ok "its candidate tags are removed" no has tags candidate
ok "none of these count as errors" eq "$RC" 0

;;
failure)
reset; setup false broken/repo app/fail app/alt/api; run
ok "a failure does not stop the other images" eq "$(status broken/repo) $(status app/fail) $(status app/alt/api)" "failed failed patched"
ok "the exit code is 1 after a failure" eq "$RC" 1
;;
esac
