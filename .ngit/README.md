# .ngit — Nostr CI (ngit-ci)

ngit-ci reads workflows from `.ngit/act/workflows/` **only** — files under
`.github/workflows/` are detected but never executed. This repository has no
GitHub workflow; nothing else is affected either way.

## What runs, and why

`act/workflows/python-test.yml` is the daemon's test job:

1. `actions/setup-python` → **3.11** (the README's floor for the daemon:
   "any Linux with Python 3.11+"), then `python --version`.
2. Install dependencies — `requirements-dev.txt` when present (it pulls
   `requirements.txt` plus `pytest`), otherwise `requirements.txt`, otherwise
   report that the commit has neither.
3. `python -m compileall -q daemon` when `daemon/` is present.
4. `python -m pytest -q` when `tests/` is present.

Those are the repository's own entry points: `requirements.txt` is what the
README tells operators to install, and `tests/` + `requirements-dev.txt`
(`pytest>=8.0`) are the daemon's test suite.

Each step copes with the tree not being there, because **the default branch
carries documentation only today**: `main` holds `README.md`, `docs/`,
`AGENTS.md` and `.env.example`, while `daemon/` and `tests/` live on the `phase*`
branches. Consequently a push to `main` reports "no `daemon/` package at this
commit" and "no `tests/` directory at this commit", and the job becomes a real
test run the moment that code merges into `main`. Pull requests trigger the same
file, so a PR from a `phase*` branch runs the real suite immediately.

Both paths were exercised locally when this file was added: on the `main` tree
all three steps report "not present" and the job is green; on the
`phase3-security-hardening` tree `pip install -r requirements-dev.txt` succeeds,
`python -m compileall -q daemon` is clean, and `python -m pytest -q` reports
**95 passed**.

## Triggers

Push to **`main`** (this repository's default branch) and pull requests.
`schedule` is not supported by ngit-ci and is not used.

**This deployment runs the `request-required` policy.** Ordinary push and PR
runs do not start until a maintainer publishes a standing **Service Request
(kind 9843)** naming the coordinator and this repository; until then the
coordinator logs `Skipping push trigger until an authorized Service Request is
observed`. Manual triggers (`ngit ci trigger`, or gitworkshop's retry button)
are one-shot and bypass the gate.

```bash
nak event --sec <maintainer-nsec> -k 9843 -c "" \
  -t "a=30617:<maintainer-hex>:tollgate-nostr-daemon" \
  -t "p=<coordinator-hex>" \
  wss://relay.ngit.dev wss://gitnostr.com
```

## Reading results

- `ngit ci status <commit|pr>` — job and workflow state for a commit or PR.
  (Older `ngit` builds lack the `ci` subcommand; gitworkshop.dev shows the same
  results against the commit or PR, and `nak` reads them directly.)
- Published kinds: **39842** workflow progress, **9841** job result (carries
  the job's log tail), **9842** workflow result/conclusion. Each names the
  commit, the workflow path, and the SHA-256 of the workflow file's content, and
  the 9842 event's `q` tag quotes the Service Request for a gated run.

```bash
# results from the coordinator that ran the job
nak req -k 9842 -a "$COORD_HEX" -l 5  wss://relay.ngit.dev   # conclusions
nak req -k 9841 -a "$COORD_HEX" -l 20 wss://relay.ngit.dev   # per-job + log tail
```

## Not run here (deliberately)

- **The daemon smoke test.** AGENTS.md's "Testing before any real publish"
  starts `python -m daemon.main`, which needs live relays, a daemon nsec, and a
  TollGate router exposing `/var/run/tollgate.sock`, and then sends a real
  `kind:31999` command to a whitelisted key. That is an operator action against
  a device, not something a CI container can honestly claim to have done.
- **The history secret scan.** `.githooks/pre-push` scans **full repository
  history** against `.secret-patterns.txt`. ngit-ci's checkout is shallow, so
  that scan cannot see the history it is meant to scan; running a truncated
  version would produce a green result that means nothing. It stays a local
  hook (`.githooks/pre-commit` remains the per-commit guard).
- **Ansible playbook lint/`--check`.** The playbooks target a router or a Debian
  host over SSH with a real inventory, and the repository documents no linter.
  Neither is portable to this container.
- **No secrets are used anywhere in this workflow** — ngit-ci has no
  `GITHUB_TOKEN`, and the daemon's nsec must never reach CI.
