# Behind a firewall, use a Harbor proxy cache:
#   --build-arg REGISTRY=harbor.example.com/dockerhub-proxy
ARG REGISTRY=docker.io
FROM ${REGISTRY}/library/alpine:3.25.1

LABEL org.opencontainers.image.source=https://github.com/byilmaz-dev/kalafat \
      org.opencontainers.image.licenses=Apache-2.0

ARG TARGETARCH
ARG COPA_VERSION=0.16.0
ARG TRIVY_VERSION=0.77.0

RUN apk add --no-cache bash ca-certificates coreutils curl jq

RUN set -eu; \
    case "${TARGETARCH:=amd64}" in \
      amd64) trivy_arch=64bit; \
             copa_sha=49fcebeaf5456b7aaaf9f9d2d03d89601e87138107d6567dd1e7b19ad81fa196; \
             trivy_sha=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 ;; \
      arm64) trivy_arch=ARM64; \
             copa_sha=e19d15468226f26c651b34c66a51a941c6edf691261d7022ff55b23677c2cdf6; \
             trivy_sha=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595 ;; \
      *) echo "unsupported architecture: $TARGETARCH"; exit 1 ;; \
    esac; \
    gh=https://github.com; \
    curl -fsSL -o /tmp/copa.tgz "$gh/project-copacetic/copacetic/releases/download/v${COPA_VERSION}/copa_${COPA_VERSION}_linux_${TARGETARCH}.tar.gz"; \
    curl -fsSL -o /tmp/trivy.tgz "$gh/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${trivy_arch}.tar.gz"; \
    echo "$copa_sha  /tmp/copa.tgz" | sha256sum -c -; \
    echo "$trivy_sha  /tmp/trivy.tgz" | sha256sum -c -; \
    tar -xzf /tmp/copa.tgz -C /usr/local/bin copa; \
    tar -xzf /tmp/trivy.tgz -C /usr/local/bin trivy; \
    rm /tmp/copa.tgz /tmp/trivy.tgz

COPY --chmod=0755 patch.sh /usr/local/bin/patch.sh
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/patch.sh"]
