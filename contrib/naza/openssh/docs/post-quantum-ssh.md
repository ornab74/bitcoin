# Post-quantum administrative SSH and the OpenSSH fork

Roadscanner's application/report encryption and Cloudflare Tunnel settings
protect different boundaries from administrative SSH. This change provides
an explicit SSH policy helper plus a reproducible downstream OpenSSH fork.
It does not change a deployed server, establish incident root cause, or alter
the existing application encryption.

## The fork

`deploy/openssh/roadscanner-openssh-pq.patch` contains the complete downstream
change against Portable OpenSSH **10.6p2**, commit
`d449e662b6b8b8cb20e852d8084c269af1c5e8f1`. Provenance, the downstream commit
and patch SHA-256 are recorded in `deploy/openssh/UPSTREAM.json`.

The patched build identifies itself as `OpenSSH_10.6p2-qrs0.1`. Compiled
client/server defaults permit only the supported ML-KEM-768/X25519 and
SNTRUP761/X25519 hybrid exchanges, with AES-256-GCM as the bulk cipher.
Upstream cryptographic implementations, framing, authentication and randomness
are retained. Operator configuration can still override compiled defaults;
the helper below enforces its policy using explicit command-line allowlists.

The first development fork built successfully. Its checks passed: 332 upstream
in-memory KEX/rekey tests, 19 helper tests, compiled client/server policy
checks, and four isolated loopback cases, including PQ signatures and rejection
of classical-only exchange and incorrect host pins. Read the detailed
[validation record](../deploy/openssh/VALIDATION.md) for the scope and limits.

This repository carries the fork as a patch so it is reproducible and
reviewable alongside Roadscanner deployment work. It is not a claim that a
separate GitHub fork repository has been created.

## Use the helper with an existing compatible OpenSSH client

This requires Python 3 and OpenSSH. The first release supports direct terminal
connections with public-key authentication. It deliberately bypasses user and
system SSH configuration; existing aliases, bastions, ProxyCommand, MFA,
SCP/SFTP and IDE workflows need a separate adaptation. Do not remove required
MFA or bastion controls to use it.

Inspect local capabilities without making a network connection:

```bash
python3 scripts/pq_ssh.py info
```

Independently verify the server's public host key and put it in a dedicated
known-hosts file. The hostname/IP and optional `[host]:port` must match the
intended connection. A network key scan alone is not identity verification.
Keep the private user key on the client. Then replace the placeholders:

```bash
python3 scripts/pq_ssh.py check \
  --host YOUR_DROPLET_HOST \
  --user YOUR_ADMIN_USER \
  --identity ~/.ssh/id_ed25519 \
  --known-hosts ~/.ssh/roadscanner_known_hosts
```

The check makes a **fresh** connection, requests only `true` remotely, and
emits a bounded JSON report with selected algorithms. It requires a hybrid PQ
KEX and AES-256-GCM; unknown host keys, unsupported algorithms or incomplete
verification fail. It disables connection sharing, compression, agent/X11
forwarding, inherited port forwards, password methods and local commands.
It does not update the trust file. Diagnostic stdout is discarded and raw
stderr is not printed. Ordinary server authentication logs may still be written.

The check uses batch authentication. Unlock an encrypted key in your normal
local agent first when needed; a matching explicitly selected agent key can be
used, but the agent is not forwarded. A failed authentication is not evidence
of absent PQ support and must not cause algorithm fallback.

For the interactive session, use the same arguments with `connect`:

```bash
python3 scripts/pq_ssh.py connect \
  --host YOUR_DROPLET_HOST \
  --user YOUR_ADMIN_USER \
  --identity ~/.ssh/id_ed25519 \
  --known-hosts ~/.ssh/roadscanner_known_hosts
```

### Post-quantum signatures

OpenSSH 10.6 enabled `ssh-mldsa44-ed25519`. Once the client and server support
it and the corresponding host/user keys are provisioned and independently
enrolled, add `--require-pq-signatures` with the corresponding identity file.
This restricts host/user signature algorithms. The server must require actual
public-key authentication; the interactive native client can otherwise accept
the protocol's `none` authentication response. The diagnostic `check` verifies
that public-key authentication actually occurred.

PQ KEX does not make existing Ed25519 or RSA authentication keys post-quantum.
Earlier experimental OpenSSH PQ signature keys require migration under the
10.6 release guidance. The standard helper mode still supports verified
classical identity keys while requiring PQ key exchange.

## Reproduce the fork

Clone the official upstream release into a new directory:

```bash
git clone --depth 1 --branch V_10_6_P2 \
  https://github.com/openssh/openssh-portable.git roadscanner-openssh-pq
cd roadscanner-openssh-pq
git rev-parse HEAD
```

**Stop if the output differs from
`d449e662b6b8b8cb20e852d8084c269af1c5e8f1`.** Check the patch digest against
`deploy/openssh/UPSTREAM.json`, then apply it using the real absolute path:

```bash
git switch -c qrs/pq-transport-v0.1
git apply --check /ABSOLUTE/PATH/roadscanner/deploy/openssh/roadscanner-openssh-pq.patch
git apply /ABSOLUTE/PATH/roadscanner/deploy/openssh/roadscanner-openssh-pq.patch
```

Follow the patched `contrib/roadscanner-pq/README.md` to build in an isolated
directory. The upstream licenses are retained; new helper additions have an
ISC license. Do not install over system `ssh` or reload the production daemon
as part of a build check.

The helper uses `ssh` on `PATH`. To select the fork without replacing the
system client, run it with the absolute build directory first on `PATH`:

```bash
PATH="/ABSOLUTE/PATH/roadscanner-openssh-pq/build-qrs:$PATH" \
  python3 scripts/pq_ssh.py info
```

Run the repository helper tests with:

```bash
python3 -m unittest discover -s tests -p test_pq_ssh.py -v
```

The compiled-default and loopback regressions are included in the fork patch;
their commands are in the validation record.

## Server deployment

Stage `deploy/openssh/sshd-pq.conf.example` with the actual server's supported
algorithm names and include order. It is a transport fragment, not a complete
replacement for the distribution configuration. Preserve authentication,
MFA, account restrictions, audit and sandboxing settings.

Keep an existing administrator session and a tested recovery path. Validate
the actual daemon with `sshd -t` and inspect `sshd -T` before reloading the
correct operating-system service. Use `-T -C` for applicable authentication
Match rules. OpenSSH generally takes the first obtained option value, so a
late-named include is not guaranteed to override an earlier setting. Verify
a second fresh session before ending the original one.

DigitalOcean's Droplet Console uses SSH; the separate Recovery Console uses
VNC. Verify their compatibility and availability before making a server-wide
PQ-only change. Installing the binary or changing a file alone is not
evidence of the algorithms used by a live connection.

## Further application protection

The [encrypted booklet design](pq-booklets-design.md) now has a separate
[experimental application prototype](../research/palette-pq/README.md):
independently enrolled palette compartments, ML-KEM-1024, per-record AES-GCM
keys, mandatory lattice-based and hash-based signatures, complete bundle
validation, and a persistent acceptance ledger. It is not part of the SSH
protocol or deployed report path. The local model adapter accepts only an
unsigned typed proposal; trusted policy and cryptographic checks still govern
acceptance. No physical quantum device has been connected or evaluated.

SSH encryption protects transport. A service executing plaintext still has
access to it. This change does not alter cloud-panel/API, database, model
provider, application, log or backup trust boundaries.

## Official references

- [OpenSSH portable source](https://www.openssh.org/portable.html)
- [OpenSSH PQ KEX guidance](https://www.openssh.org/pq.html)
- [OpenSSH 10.6 signatures](https://www.openssh.org/txt/release-10.6)
- [Portable 10.6p2 release](https://www.openssh.org/txt/release-10.6p2)
- [SSH client policy](https://man.openbsd.org/ssh_config)
- [Daemon policy](https://man.openbsd.org/sshd_config)
- [DigitalOcean consoles](https://docs.digitalocean.com/products/droplets/how-to/connect-with-console/)
