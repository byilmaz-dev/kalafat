#!/usr/bin/env bash
# End-to-end test: a real Harbor in kind, real Trivy, Copa and BuildKit, real old images.
# Meant for a disposable Linux machine such as a GitHub Actions runner: it needs sudo,
# edits /etc/hosts and adds a route. Needs docker, kind, kubectl, helm, jq, openssl.
set -euo pipefail
cd "$(dirname "$0")/.."

[ "${CI:-}" = true ] || { echo "Refusing to run outside CI; set CI=true on a disposable machine"; exit 1; }

HARBOR=harbor.harbor.svc
CRANE=gcr.io/go-containerregistry/crane:v0.22.1
HARBOR_CHART=1.20.0
NGINX=demo/web/nginx:1.25.3     # Debian, nested repository name
ALPINE=demo/alpine:3.18.0       # Alpine, multi-arch index
T=$(mktemp -d)

step() { printf '\n== %s\n' "$*"; }
api() { curl -sS --fail-with-body --cacert "$T/ca.crt" -u "admin:$PASS" -H 'Content-Type: application/json' "$@"; }
artifact() { # project/repo:tag
  local repo=${1#*/}; repo=${repo%:*}
  echo "https://$HARBOR/api/v2.0/projects/${1%%/*}/repositories/${repo//\//%252F}/artifacts/${1##*:}"
}
crane() { docker run --rm --network host -v "$T:/t:ro" -e DOCKER_CONFIG=/t/docker -e SSL_CERT_FILE=/t/bundle.crt "$CRANE" "$@"; }

step "Cluster, certificate and Kalafat image"
PASS=$(openssl rand -hex 12)Aa1
sudo sysctl -qw kernel.apparmor_restrict_unprivileged_userns=0
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=kalafat-e2e-ca -keyout "$T/ca.key" -out "$T/ca.crt" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=$HARBOR" -keyout "$T/tls.key" -out "$T/tls.csr" 2>/dev/null
openssl x509 -req -in "$T/tls.csr" -CA "$T/ca.crt" -CAkey "$T/ca.key" -CAcreateserial -days 2 \
  -extfile <(echo "subjectAltName=DNS:$HARBOR") -out "$T/tls.crt" 2>/dev/null
cat /etc/ssl/certs/ca-certificates.crt "$T/ca.crt" > "$T/bundle.crt"
docker build -q -t kalafat:e2e image & build=$!
docker pull -q "$CRANE" & pull=$!
kind create cluster --name kalafat --wait 120s
wait "$build"; wait "$pull"
kind load docker-image kalafat:e2e --name kalafat

step "Harbor"
kubectl create namespace harbor
kubectl -n harbor create secret generic harbor-tls \
  --from-file=tls.crt="$T/tls.crt" --from-file=tls.key="$T/tls.key" --from-file=ca.crt="$T/ca.crt"
helm install harbor harbor --repo https://helm.goharbor.io --version "$HARBOR_CHART" -n harbor \
  --set expose.type=clusterIP --set expose.tls.certSource=secret --set expose.tls.secret.secretName=harbor-tls \
  --set externalURL="https://$HARBOR" --set harborAdminPassword="$PASS" \
  --set persistence.enabled=false --set trivy.enabled=false --wait --timeout 8m >/dev/null
# Reach the ClusterIP through the kind node. Unlike port-forward, this survives large image pulls.
harbor_ip=$(kubectl -n harbor get svc harbor -o jsonpath='{.spec.clusterIP}')
node_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' kalafat-control-plane)
sudo ip route add "$harbor_ip/32" via "$node_ip"
echo "$harbor_ip $HARBOR" | sudo tee -a /etc/hosts >/dev/null
for _ in $(seq 30); do api "https://$HARBOR/api/v2.0/health" >/dev/null 2>&1 && break; sleep 2; done

step "Old public images and a least-privilege robot account"
api -X POST "https://$HARBOR/api/v2.0/projects" -d '{"project_name":"demo","metadata":{"public":"false"}}'
mkdir "$T/docker"
jq -n --arg h "$HARBOR" --arg a "$(printf 'admin:%s' "$PASS" | base64 -w0)" '{auths:{($h):{auth:$a}}}' > "$T/docker/config.json"
chmod -R a+rX "$T"
crane copy --platform linux/amd64 docker.io/library/nginx:1.25.3 "$HARBOR/$NGINX"
crane copy docker.io/library/alpine:3.18.0 "$HARBOR/$ALPINE"
ROBOT=$(api -X POST "https://$HARBOR/api/v2.0/robots" -d '{"name":"kalafat","duration":-1,"level":"system",
  "permissions":[{"kind":"project","namespace":"demo","access":[
    {"resource":"repository","action":"pull"},{"resource":"repository","action":"push"},{"resource":"repository","action":"list"},
    {"resource":"artifact","action":"read"},{"resource":"artifact","action":"list"},
    {"resource":"tag","action":"create"},{"resource":"tag","action":"delete"},{"resource":"tag","action":"list"}]}]}')

step "Kalafat"
kubectl create namespace kalafat
kubectl -n kalafat create secret docker-registry harbor-kalafat --docker-server="$HARBOR" \
  --docker-username="$(jq -r .name <<<"$ROBOT")" --docker-password="$(jq -r .secret <<<"$ROBOT")"
kubectl -n kalafat create configmap harbor-ca --from-file=ca.crt="$T/ca.crt"
cat > "$T/values.yaml" <<YAML
harbor: {host: $HARBOR}
caConfigMap: harbor-ca
image: {repository: kalafat, tag: e2e}
resources: {patcher: {requests: {cpu: 100m}}, buildkit: {requests: {cpu: 100m}}}
# A public mirror stands in for an internal one, to exercise the redirect.
aptMirrors:
  deb.debian.org/debian: http://cdn-fastly.deb.debian.org/debian
  deb.debian.org/debian-security: http://cdn-fastly.deb.debian.org/debian-security
images:
  - repository: ${NGINX%:*}
    tagPattern: '^[0-9.]+\$'
    helm: {release: web, namespace: prod, chart: oci://$HARBOR/charts/web, version: 1.0.0}
  - repository: ${ALPINE%:*}
    tagPattern: '^[0-9.]+\$'
YAML

run() { # name [helm flags]
  local name=$1 state; shift
  helm upgrade --install kalafat chart -n kalafat -f "$T/values.yaml" "$@" >/dev/null
  kubectl -n kalafat create job --from=cronjob/kalafat "$name" >/dev/null
  for _ in $(seq 180); do
    state=$(kubectl -n kalafat get job "$name" -o jsonpath='{.status.conditions[?(@.status=="True")].type}')
    case "$state" in *Complete*|*Failed*) break ;; esac
    sleep 5
  done
  kubectl -n kalafat logs "job/$name" -c patcher > "$T/$name.log" || true
  grep -E -- '-> |helm upgrade|ERROR|WARNING' "$T/$name.log" || true
  if [[ "$state" != *Complete* ]]; then
    tail -n 80 "$T/$name.log"
    kubectl -n kalafat describe pod -l "job-name=$name" | tail -n 40
    for c in buildkitd apt-mirror; do echo "-- $c"; kubectl -n kalafat logs "job/$name" -c "$c" --tail 40 || true; done
    exit 1
  fi
}
check() { local what=$1; shift; if "$@"; then echo "ok   $what"; else echo "FAIL $what"; exit 1; fi; }
logged() { grep -qE -- "$2" "$T/$1.log"; }
absent() { ! api "$(artifact "$1")" >/dev/null 2>&1; }
platforms() { api "$(artifact "$1")" | jq -c '[.references[]?.platform | "\(.architecture)\(.variant // "")"] | sort'; }

step "Dry run"
run dry
check "nginx needs a patch" logged dry "$NGINX -> would-patch"
check "alpine needs a patch" logged dry "$ALPINE -> would-patch"
check "nothing was pushed" absent "$NGINX-patched-1"

step "Patch"
before=$(platforms "$ALPINE")
run patch --set dryRun=false
check "nginx was patched" logged patch "$NGINX -> patched"
check "alpine was patched" logged patch "$ALPINE -> patched"
check "the helm command is printed" logged patch "helm upgrade web .*image.tag=1.25.3-patched-1"
check "no nginx candidate is left" absent "$NGINX-copa-candidate"
check "no alpine candidate is left" absent "$ALPINE-copa-candidate"
check "no per-arch alpine candidate is left" absent "$ALPINE-copa-candidate-amd64"
check "every platform is still in the index: $before" [ "$before" = "$(platforms "$ALPINE-patched-1")" ]
kubectl -n kalafat logs job/patch -c apt-mirror > "$T/mirror.log"
check "apt went through the mirror redirect" grep -q 'http://deb.debian.org.* 200 ' "$T/mirror.log"
sudo mkdir -p "/etc/docker/certs.d/$HARBOR"; sudo cp "$T/ca.crt" "/etc/docker/certs.d/$HARBOR/ca.crt"
check "the patched nginx still works" docker --config "$T/docker" run --rm "$HARBOR/$NGINX-patched-1" nginx -t

step "Second run"
run again --set dryRun=false
check "no second nginx tag" absent "$NGINX-patched-2"
check "no second alpine tag" absent "$ALPINE-patched-2"

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  { echo '```'; cat "$T"/{dry,patch,again}.log | grep -E -- '-> '; echo '```'; } >> "$GITHUB_STEP_SUMMARY"
fi
echo "End-to-end test passed"
