# Kalafat

![Kalafat adds a patch layer on top of an image. Fixable critical and high findings: nginx 1.25.3 from 150 to 0, alpine 3.18.0 from 9 to 0](docs/banner.png)

[![CI](https://github.com/byilmaz-dev/kalafat/actions/workflows/ci.yml/badge.svg)](https://github.com/byilmaz-dev/kalafat/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**Patch OS vulnerabilities in your [Harbor](https://goharbor.io) images every night, without rebuilding them.**

[Türkçe](README.tr.md)

Harbor tells you which images are vulnerable. Fixing them usually means finding the Dockerfile, the
source and a working pipeline for every one. Kalafat closes that gap: one Helm chart that scans your
images, patches the OS packages with [Copacetic](https://github.com/project-copacetic/copacetic),
checks that the result is really better, and pushes it back under a new tag.

*Kalafat* is Turkish for caulking: sealing the seams of a ship in the harbor so you don't have to build a new one.

Real output from the end-to-end test, 1 January 2027 (fixable critical and high findings, before and after):

```text
demo/web/nginx:1.25.3 -> patched (fixable: 150 -> 0) 1.25.3-patched-1
demo/alpine:3.18.0 -> patched (fixable: 9 -> 0) 3.18.0-patched-1
```

## How it works

```mermaid
flowchart LR
  H[(Harbor)] -->|newest tags| S[Trivy scan]
  S -->|nothing fixable| D[done]
  S -->|fixable CVEs| P[Copa + BuildKit<br/>add a patch layer]
  P -->|candidate tag| V[scan again]
  V -->|better| T["1.4.0-patched-1"]
  V -->|not better| X[discard]
  T --> H
  T --> U[ready-to-run<br/>helm upgrade command]
```

- **Your original tags never change.** Patches get their own tag, such as `1.4.0-patched-1`.
- **Only verified images get a final tag.** It goes to the exact digest that was scanned again.
- **Layers don't pile up.** Every patch starts from the original image.
- **You decide when to deploy.** Kalafat logs the `helm upgrade` command and never runs it.
- **Works behind a firewall.** Supports proxies, private CAs, Harbor proxy caches and internal Debian/Ubuntu mirrors.
- **Nothing is installed on your nodes.** It is one CronJob with rootless BuildKit. There is no Docker socket and no operator.

## Quick start

You need Kubernetes 1.30+, Helm 3.8+ and Harbor.

1. In Harbor, create a robot account for your projects with these permissions: repository pull, push and list;
   artifact read and list; tag create, delete and list.

2. Create the namespace and the Secret:

   ```bash
   kubectl create namespace kalafat
   # Rootless BuildKit needs an Unconfined seccomp profile, which baseline and restricted do not allow.
   kubectl label namespace kalafat pod-security.kubernetes.io/enforce=privileged
   kubectl -n kalafat create secret docker-registry harbor-kalafat \
     --docker-server=harbor.example.com --docker-username='robot$kalafat' --docker-password='...'
   ```

3. Describe your images in `values-prod.yaml`:

   ```yaml
   harbor:
     host: harbor.example.com
   images:
     - repository: apps/orders-api
       tagPattern: '^v?[0-9]+\.[0-9]+\.[0-9]+$'
   ```

4. Install it and start a run right away:

   ```bash
   helm upgrade --install kalafat oci://ghcr.io/byilmaz-dev/charts/kalafat -n kalafat -f values-prod.yaml
   kubectl -n kalafat create job --from=cronjob/kalafat first-run
   kubectl -n kalafat logs -f job/first-run -c patcher
   ```

The first run only reports (`dryRun: true`). When the report looks right, set `dryRun: false`.
Every setting is documented in [chart/values.yaml](chart/values.yaml).

## When to use it, and when not to

| Situation | What to do |
|---|---|
| CVE in an OS package (openssl, glibc, curl...) | Kalafat |
| CVE in an application library (npm, pip, Maven, Go) | Upgrade the dependency and rebuild |
| Public image with a newer release | Upgrade the version in your Helm values |
| Public image with no fixed release yet | Copy it to a normal Harbor project and let Kalafat patch it |

A patch is a bridge, not a replacement for rebuilding. If the next CI build uses an old base image,
the CVE comes back, so build with `--pull --no-cache` and rebuild regularly.

## Restricted networks

Allow hosts by name rather than by IP, because CDN addresses change.

| From | To | Why |
|---|---|---|
| CronJob pod | Harbor | Images and API |
| CronJob pod | Package repositories of your base images, ports 80 and 443 | Patches |
| CronJob pod or Harbor proxy cache | `mirror.gcr.io`, `googlecode.l.googleusercontent.com` | Trivy database |
| CronJob pod or Harbor proxy cache | `ghcr.io`, `pkg-containers.githubusercontent.com` | Trivy fallback, Copa tooling for distroless images |
| Nodes or Harbor proxy cache | `ghcr.io`, `pkg-containers.githubusercontent.com`, Docker Hub | Kalafat, BuildKit and nginx images |
| CronJob pod | `endoflife.date` | Optional; patching continues without it |

**Internal Debian/Ubuntu mirrors.** Copa uses the repositories configured inside the image. If your images
already point to your mirror, there is nothing to set. If they use `deb.debian.org` or `archive.ubuntu.com`,
redirect them without touching the image:

```yaml
aptMirrors:
  deb.debian.org/debian: https://mirror.example.com/debian
  deb.debian.org/debian-security: https://mirror.example.com/debian-security
```

This works for `http://` sources, the default in the official images. Make sure the mirror includes the
security suites, syncs at least daily, and is signed with a key that the images trust.

## Good to know

- **Save the new tag in Git too.** If your values file keeps the old tag, the next deploy brings the vulnerable image back.
- **Helm 4:** use `--rollback-on-failure` instead of `--atomic` in the logged command.
- **Signatures and attestations** of the original image are not carried over. Sign the patched image if your cluster verifies signatures.
- **Harbor's "Prevent vulnerable images from running"** may also block Kalafat from pulling the source image. Try it on one project first.
- **Immutable tag rules** must not match `*-copa-candidate*`, or the temporary tags cannot be deleted.
- **Old patches:** add a Harbor retention rule for `*-patched-*` tags.

## Status

Kalafat is young. CI runs the whole flow against a real Harbor in kind, with real Debian and Alpine images,
a private CA and an apt mirror redirect. Outbound proxies, Harbor proxy caches and arm64 nodes are supported
but not covered by a test yet, and Kalafat has not seen many production clusters. Start with `dryRun`, then a test environment.

## Contributing

Issues and pull requests are welcome, in English or Turkish. See [CONTRIBUTING.md](CONTRIBUTING.md).
If Kalafat saves you a rebuild, a ⭐ helps others find it.

## Credits

The heavy lifting is done by [Copacetic](https://github.com/project-copacetic/copacetic),
[Trivy](https://github.com/aquasecurity/trivy), [BuildKit](https://github.com/moby/buildkit) and
[Harbor](https://github.com/goharbor/harbor). Kalafat is an independent project and is not affiliated with them.

Licensed under [Apache-2.0](LICENSE).
