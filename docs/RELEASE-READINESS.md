# Bounded release contract and operator guide

Version `1.2.0` retains the bounded controls and
opt-in [C2-C6 execution profiles](CHECKLIST-EXECUTION.md)
alongside the offline [checklist planning profile](CHECKLIST-COVERAGE.md). Their measured
support boundaries remain separate from each target's unverified item outcomes.
It is not a general vulnerability detector, a certification, a guarantee against
compromise or permission to test a system.
Read [observed results](../STATUS.md) before selecting a capability.

## Version 1.2.0 upgrade

Use the reviewed 1.2.0 manager outside the installed directory. Retain the
previous archive, manager and private state. Verify the installed digest before
upgrading. Create a new assessment and obtain fresh review and execution
authority. Older observations remain historical. Service recovery now requires
an independent identity read before the protected resource read. Use the
[current evidence contract](CHECKLIST-EXECUTION.md) and matching workers.
The manager checks required file inventories and retains explicit restoration
support for 1.0.0 and 1.1.0. The archive and management schemas remain at 1.

## Version 1.1.0 delivery

The additive package includes optional reviewed Cloudflare source guidance and
the Windows immutable file-information layout fix. It changes no package/state
schema, execution authority or process deadline. See the
[integration guide](CLOUDFLARE-INTEGRATION.md) for its supported role and the
[README](../README.md#upgrade-an-existing-managed-installation) for upgrade steps.
The release passed actual Windows/Linux fresh installation and upgrade from the
original published `1.0.0`, including protected private-state/backup/access checks,
interrupted-upgrade recovery, explicit restoration and uninstall. Independent
security/interface reviews, native source/artifact secret/configuration scans and
all five exact-revision pre/post-merge jobs passed. Host registration was checked
as metadata discovery only. See [STATUS](../STATUS.md) for attribution and limits.

## Published 1.2.0 identity

- [Release and downloads](https://github.com/pooyahayati/Cybersecurity-Skills/releases/tag/v1.2.0), published 2026-12-13 (Tehran).
- Tag `v1.2.0` points to `8f241a2f3020eba9fd8ee54b7213523a19c5fb12`.
- Asset `cybersecurity-skills-1.2.0.zip` has SHA-256
  `a6d4fe5cdc1e50279a73c7450e0d4debc207d0eda4186edb63f58f7e0a2fc893`.
- Anonymous downloads matched the approved ZIP and checksum. All 121 files
  matched their manifest and source. The [release evidence](../STATUS.md#published-stable-120)
  separates hosted checks from local installation and candidate observations.

## Historical published 1.1.0 identity

- [Release and downloads](https://github.com/pooyahayati/Cybersecurity-Skills/releases/tag/v1.1.0), published 2026-11-11.
- Tag `v1.1.0`; frozen source `03db99364cab9c845a8a9aa01fc5f04469f0845a`.
- Asset `cybersecurity-skills-1.1.0.zip`; SHA-256
  `e8c1b70a2b5688968073e7e98a9b2b6c92cf3f5b7fef31c1990f65c12b4d68c5`.
- Anonymous public ZIP and checksum downloads match the approved files
  byte-for-byte. Tag target, API asset digests, manifest and all 121 payload files
  agree. Official current-head resolution selects `v1.1.0`.
- The original `1.0.0` release remains unchanged. Later main-branch documentation
  does not replace either published archive.

## Historical published 1.0.0 identity

- [Release and downloads](https://github.com/pooyahayati/Cybersecurity-Skills/releases/tag/v1.0.0), published 2026-11-10.
- Tag `v1.0.0`; frozen source `4e5c838c8c854bba1b5243e850a3db18dde9faff`.
- Asset `cybersecurity-skills-1.0.0.zip`; SHA-256
  `799f02bbee3129220f7fbfaa3d25c0888ee9b3f9a17283396ca21606168a69a4`.
- Public ZIP and checksum downloads match the approved private files byte-for-byte.
  Tag target, API asset digests, package version and all 117 payload files agree.

Use the named release asset for installation. GitHub source archives are different
files. The approved ZIP is immutable in this delivery; later main-branch usage
documentation does not replace it or change its source identity. A digest proves
content agreement, not independent publisher authentication.

## Supported capability contract

| Capability | Supported behavior | Remaining boundary |
|---|---|---|
| M1 execution control | Current-source resolution/review, exact component identity, bounded offline Docker execution, private receipts | Requires current accepted prerequisites and actual host enforcement; no stale fallback |
| M2 scope and evidence | Explicit target/access scope, redacted findings, counterevidence and incomplete-coverage reports | Available evidence cannot prove unseen infrastructure or deployed correspondence |
| M3 source and correction | Finite source leads, reviewed proposals and authorized Python model retests | Syntax leads are not confirmed exploits; arbitrary languages/databases need additional reviewed evidence |
| M4 runtime and release | Exact authorized web reads, role comparisons, selected current Trivy secret/configuration rules, local artifact observations | No broad active scanning, remote administration, full CVE coverage or deployment approval |
| M5 resilience | Bounded read workloads, offline SQLite integrity/restoration, receiver acknowledgments and private incident chronology | No business-write load, whole-service recovery proof, automatic containment or recurring monitoring |
| M6 package management | Exact-source archive, data-only inspection, explicit-root managed install/update/uninstall, interruption recovery | Integrity is not publisher authentication; trust the management host and exclude foreign concurrent writers |
| C2-C6 checklist evidence | Selected current dependency data, bounded HTTP/passive leads, HTTP/SQLite scenarios, service/publisher policy and instrumented recovery | Finite profiles in the execution guide; no broad browser, cloud, SIEM or production security claim |

All eleven domain modules remain guidance. Optional specialists require current
identity and instruction review when selected; none is automatically installed or
required merely to load this skill. Version labels never bypass M1 freshness.

Python 3.11 and the current Python 3 release on Windows/Linux are the maintained
test matrix. Package management supports owned local directories. macOS, network
shares, power-loss durability and hostile writers with the same account are not
qualified. Docker, Git, Trivy, k6, ZAP and Cosign are operation-specific external requirements,
not bundled dependencies. A Docker executable's presence does not prove isolation.
See the operation guides for actual preflight and explicit scope/budget contracts.

## Version and compatibility rules

Supported canonical labels are `0.MINOR.PATCH-dev`, `MAJOR.MINOR.PATCH-rc.N`
and `MAJOR.MINOR.PATCH`, where release major and candidate number start at one.
Numbers use ASCII digits without leading zeroes. Prefixes, build metadata,
arbitrary prerelease names and floating labels are unsupported. Archive and skill
metadata must agree. These label rules apply to package metadata; the GitHub tag
for version `1.2.0` is `v1.2.0`. Candidate/stable packages must include lifecycle/support
content. The skill header accepts only its documented plain-scalar fields and
one `metadata` mapping with one author and version; duplicate keys, YAML aliases,
tags, quoted/block scalars, invalid controls/separators, trailing colons and
ambiguous comments are rejected. Packages must
preserve `maturity: bounded-qualification` and `operational: false`.
The latter means general operational assessment qualification is not established;
it does not deny the individually documented implemented controls.

The archive manifest and managed installation format remain schema 1. Upgrading
does not migrate assessment data or extend execution authority.
Receipts stay outside the immutable install. Existing content-identity checks can
invalidate prior assessment evidence after an upgrade: preserve historical state,
create fresh required context and rerun affected checks. Do not rewrite history to
make old evidence appear current. M1 re-resolves actual source; a version label
does not make an unmerged archive the current official head.

The old development manager rejects release-candidate/stable version syntax.
Use the newly reviewed trusted management tool outside the installation for this
upgrade and retain it for recovery. Do not run the installed manager while that
same directory is being replaced. A future incompatible state change requires an
explicit migration and recovery contract before support is claimed.

## Install, inspect, upgrade and restore

1. Review the publisher, exact commit, license, changes and package digest through
   a trusted delivery channel. A digest supplied beside untrusted bytes is not
   publisher authentication. Inspect using the trusted external management tool.
2. Choose an explicit existing skills root and a new private management path
   outside it. Follow [package commands](M6-QUALIFICATION.md). Do not put customer
   evidence, credentials, notes or interpreter caches inside the managed skill.
3. Run the offline diagnosis after installation:

   ```sh
   python -I -B /trusted/source/scripts/m6_package.py diagnose --skills-root /chosen/skills --state /private/package-manager
   ```

   This checks actual owned bytes and reports package identity, version channel,
   Python/platform observations and prerequisite guidance. It does not start
   subprocesses, install anything, contact a service, load candidate code, check
   latest versions or prove runtime readiness. Missing/edited files or a pending
   transaction block diagnosis. A successful diagnosis alone does not authorize
   an assessment. Follow the selected M1-M5 or C2-C6 operation guide next.
4. Stop active use before updating. Preserve the existing private manager and
   assessment state; retain the verified previous archive and a tested backup of
   private state, including its private permissions. Verify backup readability
   with the relevant operation before updating; stop if that check fails. A byte
   copy alone may not preserve required Windows access controls. Supply both the
   reviewed new archive digest and the observed
   currently installed digest. Local edits or unmanaged content block mutation;
   preserve and review them instead of forcing an overwrite.
5. On interruption, use `status` and the exact pending transaction ID with
   `recover`. After successful recovery inspect the returned installed digest.
   Explicitly restoring an older verified archive uses `update` with that archive
   and the current installed digest. Restoration preserves availability of files,
   not permission to run stale assessments. Changed instructions need a host
   reload and fresh M1 acceptance before operational use.

There is no automatic channel promotion, downgrade, global install, scheduled
assessment, cloud scan or release publication. Uninstall preserves private state
and unrelated skills. Sixteen retained archives are the existing bounded cache;
reaching the limit requires a separate preservation/maintenance decision.

Guarded subprocesses retain their selected deadline even when a synchronous
authority callback blocks on I/O or control-state contention. An independent
monitor terminates a still-running child at the deadline or on monitor failure.
Failure is retained even if cleanup subsequently observes termination. Actual termination must
be observed by the parent before that deadline; a late poll or cached return code
cannot establish timely completion. A recorded timely exit can remain valid while
a synchronous callback finishes later, provided every final authority guard still
succeeds. Unknown or late completion remains blocked. The callback is not forcibly
cancelled, and the returned helper elapsed time includes validation/cleanup rather
than measuring child runtime alone. Deadline blocking never grants replay, budget
refund or a new intent;
inspect retained operation state before any further authorized action.

## Qualification and release decision

`tests/installed_workflow.py` builds an exact-commit archive and runs the existing
M1-M5 workflow assertions plus selected C2/C4/C5/C6 checks using the managed
installed modules, CLIs and worker bytes. Current ZAP/full Windows target-push
qualification is separately retained; the hosted Linux workflow does not claim
those surfaces. It records import attribution for parent and child controllers, verifies
the installed inventory again after each suite and keeps raw evidence private.
The copied test harness has no checkout scripts, configuration or documentation
beside it, so misplaced relative product-resource lookups fail. Synthetic publisher identities apply
only to owned head/worker fixtures; actual current tool metadata is still required.

`tests/host_discovery.py` checks candidate registration in a real host catalog
using an owned project and private home/configuration, without copying credentials,
invoking a model or installing globally. The observed Windows host can still
enumerate existing user-level skill metadata outside that private home; this is
not complete catalog isolation or an OS boundary. Only the candidate's exact
installed path, scope and metadata establish its registration. Catalog
registration is separate from autonomous routing, task quality and runtime
enforcement. Host protocol/version and unsupported hosts stay explicit in results.
The M6 static agent measurements remain historical; new operator observations
must use held-out requests and remain separately attributed.

Before a stable publication, require an explicitly authorized release, an exact
candidate commit, passing required platform and installed-workflow checks,
independently accepted security/contract review, no unresolved required control
failure, current prerequisite observations and native source/exact-artifact scans.
Rebuild and inspect the final stable-labelled asset, retain its digest and source
identity, and rerun affected checks after any change. Then publish only the tested
scope and actual results. A passing validator, version label, clean scan or merged
pull request is not that release decision and never an application-security pass.

## Stable-release checklist

This checklist records acceptance gates for bounded stable releases.
Published release observations are in [STATUS.md](../STATUS.md). Each final delivery
must retain its actual asset and check identities. The checklist does not authorize
publication or expand operational support.

| Gate | Existing evidence | Acceptance for the selected delivery |
|---|---|---|
| SR1: Required failures and CI | All five jobs passed before and after PR19. Each of four platform jobs ran 310 tests. The installed Linux job passed seven suites. | Preserve original failures and exact attribution; every subsequent delivered revision must satisfy its relevant checks and exact-revision hosted workflow |
| SR2: Release scope and novice behavior | The bounded candidate comparison covered five held-out synthetic requests per version. Historical blinded evaluations retain their original scope. | Preserve original oracles, outputs, exact package attribution and usability review; re-evaluate changed instructions when relevant; parity does not establish improvement or universal accuracy |
| SR3: Exact stable-labelled asset | The `1.2.0` version fields, merged revision and final ZIP matched. All five post-merge jobs reproduced the same digest. | Build from the exact selected commit, inspect the complete archive, bind digest/source and verify reproducibility and affected version/package checks |
| SR4: Installed lifecycle and host | The `1.1.0` to `1.2.0` lifecycle passed on Windows and Linux. The host recognized the installed metadata. | Bind the selected asset to installation, upgrade, protected-state preservation, restoration/uninstall and supported-host registration; retain unaffected evidence only when bytes/context justify it |
| SR5: Current prerequisites and security | The hosted runner verified current runtime and advisory inputs. Local native Trivy scans reported no secrets or configuration findings in the release inputs. | Resolve current selected tools/rules/data at preparation, review actual changes/licenses and scan final source and extracted stable bytes; no stale fallback or unexplained finding |
| SR6: Independent final acceptance | Two independent reviewers accepted the exact merged `1.2.0` package. The bounded behavior and host observations retain their limitations. | Bind final acceptance to the exact release tree, artifact, current evidence and limitations; helper, agent, host and scan evidence remain distinct |
| SR7: Publication and public verification | Stable `v1.2.0` is public. Both anonymous asset downloads, 121 payload entries and the API and tag identities matched. | Repeat explicit authority and exact public-download verification for future releases; never replace a published asset silently; global installation remains separate |

The gates require adequate relevant evidence, not a compulsory full rerun of every
unchanged historic experiment. A new version label is not new behavioral evidence.
An installed-helper pass is not proof that an agent can independently select and
explain an assessment. Use [EVALUATION.md](EVALUATION.md) for that distinction.

The following are optional scope expansions, unless promised by the selected
stable release: real browser/JavaScript/session automation; additional dependency
ecosystems, frameworks and database engines; cloud account/effective network
collectors; production capacity/outage RTO or time-based RPO; external SIEM and
real notification delivery; keyless/transparency verification; and Linux full
target-push transport. Keep each unsupported surface visible instead of silently
converting it into a passed control or a requirement to install every candidate.

## Busy control state

Concurrent use can exhaust the existing two-second SQLite lock wait. The controller
then returns a sanitized blocked result for BUSY/LOCKED codes, rolls back its
uncommitted transaction and closes the connection. This preserves authority and
state; it does not make the underlying operation replayable. A failure while
recording an already-sent request can leave an incomplete operation and consumed
budget. Inspect private operation records once contention clears. Do not delete
state, refund budgets, reset an intent or repeat an uncertain write automatically.
Unrelated database errors are not classified as ordinary contention.
