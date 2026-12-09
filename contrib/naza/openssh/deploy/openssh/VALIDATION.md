# Validation record — 0.1.0-dev

Checked on **December 8, 2026 (America/New_York)**. The actual build and tests
ran in an isolated Linux workspace. No DigitalOcean host was accessed or
changed, no system SSH installation was replaced, and no production keys or
payloads were used.

## Source and build

- Upstream: Portable OpenSSH `V_10_6_P2`, commit
  `d449e662b6b8b8cb20e852d8084c269af1c5e8f1`.
- Downstream banner: `OpenSSH_10.6p2-qrs0.1`.
- Linked OpenSSL: `OpenSSL 3.5.10 1 Dec 2026`.
- Complete `make -j2` build: **passed**.
- Upstream cryptographic primitives, protocol framing, key formats,
  authentication code and random-number generation: **not modified**.
- Source changes to compiled behavior: KEX/cipher default lists and the
  downstream version suffix. Helper/scripts/docs are additive.

The build used the release's generated configure script and a dedicated
workspace prefix. It was not installed. The platform's default configure
choices are development evidence, not a reviewed production packaging profile.

## Results

| Check | Result | What it establishes |
| --- | --- | --- |
| Compiled client defaults | Passed | Empty-config client offers only the three approved hybrid KEX names and AES-256-GCM |
| Compiled server defaults | Passed | Empty-config server has the same transport defaults |
| Compiled capability queries | Passed | Required KEX/cipher names exist in the build |
| Upstream in-memory KEX/rekey suite | **332 tests passed** | Upstream exchange/rekey regression compatibility in this build |
| Focused helper tests | **19 tests passed** | Capability gates, option construction, input validation, diagnostic handling, timeout/output bounds and native config parsing |
| Loopback base connection | Passed | Actual fresh ML-KEM-768/X25519 exchange and AES-256-GCM in both directions |
| Loopback PQ signature mode | Passed | Actual hybrid PQ host/user authentication with explicitly provisioned test keys and server/client policies |
| Loopback wrong host pin | Rejected as required | Connection fails before user authentication |
| Loopback classical-only peer | Rejected as required | Connection fails with no matching KEX; no classical fallback |
| Whitespace/diff validation | Passed | Patch contains no whitespace errors |

The upstream in-memory suite exercised legacy algorithms as well as current
ones; implementation support still exists even though the default lists are
narrowed. Legacy DH cases printed missing-installed-moduli warnings and used
the upstream fixed-modulus fallback. This did not indicate a production
connection or change to the required PQ policy.

The four loopback cases used only `127.0.0.1`, an unprivileged account, private
temporary credentials, and a temporary server restricted to `/bin/true` with
forwarding disabled. Server processes and test credential directories were
removed after the tests. They did not contact the public internet.

## Reproduce the focused checks

From the source root after compiling:

```bash
python3 regress/verify-pq-defaults.py --build-dir .
python3 -m unittest discover -s contrib/roadscanner-pq -p test_pq_ssh.py -v
python3 contrib/roadscanner-pq/test_loopback.py --build-dir .
```

For an out-of-tree build, replace `--build-dir .` with its path. The offline
helper tests use `ssh` on `PATH`; prefix `PATH` with the build directory to
test its configuration parser. The loopback regression selects the specified
build automatically and requires an unprivileged Unix account with a usable
login shell.

The upstream in-memory suite can be built and run separately:

```bash
make regress/unittests/kex/test_kex
regress/unittests/kex/test_kex
```

Consult the release's regression build rules if an out-of-tree layout needs
an adjusted target path. No test command installs a daemon.

## Not established by these checks

- The actual client's or Droplet's installed version, effective policy or
  negotiated connection.
- The cause, scope or resolution of a data-disclosure incident.
- Security of endpoint memory, cloud control-plane access, applications,
  external model APIs, logs, backups or operators.
- Production readiness across every upstream platform/build option.
- Independent cryptographic review or security certification.
- Operation of the separate encrypted booklet research layer. Its later
  application-prototype checks are documented in
  `research/palette-pq/README.md`; they are not part of these SSH tests.

Production rollout requires the operator's target configuration, verified host
identity, key enrollment, recovery plan and a fresh connection check on that
actual path. See `docs/post-quantum-ssh.md` and the patched fork's
`contrib/roadscanner-pq/README.md` for the staged procedure.
