# Contributing

Bug reports, ideas and pull requests are welcome, in English or Turkish.

## Layout

| Path | What it is |
|---|---|
| `image/patch.sh` | All the decision logic |
| `image/Dockerfile` | Pinned Trivy and Copa versions with checksums |
| `chart/` | The Helm chart |
| `tests/run.sh` | Fast tests with a fake Harbor, Trivy and Copa |
| `tests/e2e.sh` | The whole flow with a real Harbor in kind |

## Before you open a pull request

```bash
bash tests/run.sh                                # needs bash and jq, takes seconds
shellcheck -S warning image/patch.sh tests/*.sh
helm lint chart
```

CI also runs `tests/e2e.sh`. Don't run that one on your own machine: it uses sudo, edits `/etc/hosts` and adds a network route.

Please add a test when you change the behavior of `patch.sh`, and keep a pull request to one topic.

## Good first contributions

- Sign patched images with cosign
- Trigger a run from Harbor's `SCANNING_COMPLETED` webhook
- Open a pull request that updates the tag in a GitOps repository
- Send a summary to Slack or Teams

## Security issues

Please don't open a public issue. Use **Security → Report a vulnerability** on GitHub.
