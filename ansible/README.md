# tollgate-nostrd — Ansible deployment (NTD-4)

Ansible role that deploys the `tollgate-nostrd` daemon to **OpenWrt routers**
(procd init script) and **Debian/Ubuntu hosts** (systemd unit). It is the
deployment half of the project; the daemon code itself lives in `../daemon/`.

```
ansible/
├── README.md                         this file
├── ansible.cfg                       role-local ansible config
├── inventory.example.yml             copy → inventory.yml and edit
├── group_vars/nostrd_debian.example.yml   vault var template
├── playbooks/
│   ├── deploy-openwrt.yml            → [openwrt_routers]
│   └── deploy-debian.yml             → [nostrd_debian]  (DQ05)
└── roles/tollgate_nostrd/
    ├── defaults/main.yml             all knobs (overridable)
    ├── vars/main.yml                 internal paths
    ├── tasks/{main,common,openwrt,debian,firewall}.yml
    ├── handlers/main.yml             restart / reload-systemd
    └── templates/
        ├── env.j2                    /opt/tollgate-nostrd/.env
        ├── tollgate-nostrd.init.j2   /etc/init.d/tollgate-nostrd  (procd)
        └── tollgate-nostrd.service.j2 /etc/systemd/system/...service
```

## What the role does

1. Creates system **group `tollgate`** + **user `tollgate-nostr`** (nologin). The
   user is in the `tollgate` group so it can read/write the Go service socket
   `/var/run/tollgate.sock` (mode **0660**).
2. Ships the daemon source to `/opt/tollgate-nostrd/src`. Two methods, selected
   by `tollgate_nostrd_install_method`:
   - **`copy`** (default): rsync the local checkout (`tollgate_nostrd_local_src`,
     defaults to the repo root) to the target — matches the
     `tollgate-infrastructure-kit` `synchronize` convention and works before the
     GitHub remote is published. Requires `rsync` on the controller and target
     (the role installs it on Debian/OpenWrt).
   - **`git`**: `git clone` `tollgate_nostrd_repo_url` @ `tollgate_nostrd_repo_version`
     on the target. Use once the remote is public and NTD-1 has landed.
3. Installs python deps (`websockets`, `coincurve`, `bech32`, `pyyaml`) — into a
   **venv** on Debian, via `pip` on OpenWrt.
4. Renders `.env` (mode 0600) from role vars; sensitive values come from
   **ansible-vault**. `TOLLGATE_NSEC` left blank ⇒ daemon auto-generates on first
   boot (root-equivalent — protect it).
5. Installs the service unit: **procd** init script on OpenWrt (`/etc/init.d/
   tollgate-nostrd`, START=96, after `tollgate-wrt`@95), **systemd** unit on
   Debian.
6. Verifies outbound relay egress (443/80) is open — non-mutating by default.
7. Enables + starts the service **only if** `daemon/main.py` exists. Until
   **NTD-1** (core bridge) lands, the role deploys the full groundwork and
   reports "entrypoint pending" instead of starting. Set
   `tollgate_nostrd_require_entrypoint: true` to fail-fast in CI.

## Prerequisites on the target

- **Debian/Ubuntu:** none beyond SSH + sudo. The role installs python3, venv,
  pip, git, build-essential.
- **OpenWrt:** `python3` + `python3-pip` must be present (the role installs
  them via opkg, but ansible itself needs python to run modules — bootstrap a
  fresh router with `opkg update && opkg install python3 python3-pip` first, or
  use a `raw`-based bootstrap task). Dropbear SSH is fine.

### OpenWrt `coincurve` caveat

`coincurve` binds to native `libsecp256k1`. On resource-constrained OpenWrt
targets there is rarely a prebuilt wheel or the lib, so `pip install coincurve`
may need the cross toolchain + `libsecp256k1`. Options:
- build `libsecp256k1` on the SDK and `opkg install` it, then `pip install
  coincurve --no-binary :all:`, or
- run the daemon on the x86_64 OpenWrt target / a Debian sidecar where manylinux
  wheels exist (DQ05 path).

The role performs the `pip install` and reports failure clearly; it does not
silently mask a missing native lib.

## Secrets / vault

```bash
cd ansible
cp inventory.example.yml inventory.yml        # edit hosts
cp group_vars/nostrd_debian.example.yml group_vars/nostrd_debian.yml
ansible-vault create group_vars/nostrd_debian/vault.yml   # nsec, allowed_npubs
# point ansible.cfg at the password file, or export ANSIBLE_VAULT_PASSWORD_FILE
```

Never commit `.env`, `vault.yml`, `vault_pass`, or real `inventory.yml` (all
gitignored — see `../.gitignore`).

## Deploy to DQ05 (Debian/Ubuntu, the canonical VPS)

```bash
cd ansible
ansible-playbook -i inventory.yml playbooks/deploy-debian.yml -l dq05
```

After NTD-1 lands and the service starts, verify end-to-end from a controller
whose npub is in `TOLLGATE_ALLOWED_NPUBS`:

```bash
# read the daemon npub from DQ05
ssh remote-worker 'grep TOLLGATE_NPUB /opt/tollgate-nostrd/.env'

# send a health command, stream responses
nak event --sec "$NOSTR_SECRET_KEY" -k 31999 \
  -d tollgate-health -t t=tollgate-control -c '{}' $RELAYS
nak req -k 31998 -a "$DAEMON_NPUB_HEX" --stream $RELAYS | jq '.content|fromjson'
```

See `../docs/operator-guide.md` for the full command reference.

## Deploy to an OpenWrt router

```bash
ansible-playbook -i inventory.yml playbooks/deploy-openwrt.yml -l router-lab
/etc/init.d/tollgate-nostrd enable && /etc/init.d/tollgate-nostrd start   # on-box
logread -e tollgate-nostrd                                                 # logs
```
