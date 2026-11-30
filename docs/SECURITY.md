# Security policy and responsible use

## Authorized use only

CyberSift performs active network probing, reads security-relevant system
data and inspects web services. Use it only on:

- systems you own, or
- systems for which you hold explicit, written authorization to test.

Unauthorized scanning, packet capture or log inspection may violate computer
misuse laws and organizational policy. The authors accept no liability for
misuse or damage.

## Safety properties

- **No destructive operations.** No command deletes, modifies or disables
  system state. Integrity commands write only the manifest you request.
- **Confirmation for active operations.** Discovery, port/service scans and
  packet capture ask for confirmation unless `--yes` is passed. JSON mode is
  deliberately non-interactive so automation does not hang; do not use it on
  systems you are not authorized to test.
- **Privilege handling.** Capture requires root or `CAP_NET_RAW` and refuses
  otherwise. Commands that lose coverage without privileges say so instead of
  silently reporting less.
- **Input validation.** Hosts, ports, CIDR prefixes, CVE identifiers, URLs and
  numeric options are validated before use. User input is never passed to a
  shell; the project does not use `system()`, `popen()` or `exec*()`.
- **Memory safety.** Fixed buffers are written with bounded helpers; sizes are
  checked; the code builds cleanly with `-Wall -Wextra -Wpedantic`. This is
  careful C, not a formal proof of safety — report any suspected issue.
- **Secret handling.** Password values are never printed in JSON or wordlist
  output, terminal echo is disabled for prompts, and plaintext buffers are
  scrubbed best-effort. The optional NVD API key is read from the environment,
  never logged, and rejected if it contains line breaks.
- **Honest reporting.** Checks that cannot be performed are reported as
  `UNKNOWN`, not as failures or passes. Advisory matches are explicitly framed
  as version-range indications, not confirmed vulnerabilities, because
  distributions backport fixes.

## Privileges and data access

| Capability | Needed for | If missing |
| --- | --- | --- |
| root / `CAP_NET_RAW` | `network capture` | command refuses with instructions |
| root | `/etc/shadow` checks, passwordless-account detection, full socket/FD ownership | checks show `UNKNOWN`; sockets show `(not visible)` |
| root or `adm` | reading `/var/log/auth.log` on some distributions | command explains the permission problem |
| none | scanning, DNS, hashing, password analysis, web requests, `system info` | — |

## Data handling

- CyberSift does not transmit data to third parties except the NVD API when
  you invoke `vulnerability cve` (the CVE identifier only) and the target you
  explicitly ask it to request in the web module.
- Reports are written only to the path given with `--report`.
- Password audit output contains metrics, never the secret itself.

## Limitations

- Version matching is advisory-based; verify against your distribution's
  security tracker.
- Process, metadata and log findings are heuristics that require human
  judgement.
- Port scanning identifies open ports and common services, not precise
  software versions.
- TLS checks use the local trust store; corporate interception certificates
  will appear as an untrusted chain.

## Reporting a vulnerability in CyberSift

Please do not open a public issue. Contact the maintainers privately (for
example through the security contact configured on the repository) with:

- affected version or commit,
- a description and, if possible, a reproducer,
- the impact you believe it has.

Maintainers will acknowledge the report, coordinate a fix and credit you in
the changelog unless you prefer otherwise.
