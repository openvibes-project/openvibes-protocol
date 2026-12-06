# Synced Agent–Platform Plan

The ingest service is receive-only: it accepts agent data and stores it.
Anything sent to agents beyond replies to their own requests (rule bundles)
comes from a separate distribution service.

What crosses the boundary between the OpenVIBES Agent and the platform's
ingest and distribution services, what each side has built, and the order both sides deliver
in. Update this file in the same change as any contract change.

Status: **done** (implemented and tested), **todo** (specified, not built),
**design** (not yet specified), **n/a** (no work on that side).

## Routes

1. **Online.** The agent connects to the ingest service over HTTPS with mutual TLS
   on port 18423 (explicit port overrides it). Only the agent initiates
   connections; the ingest service never calls the agent.
2. **Local-only.** An agent without a configured platform never touches the
   network. It keeps findings in its own state and exports them to a file on
   request. The ingest service may later import such files, for example from
   air-gapped hosts.

## Message Inventory

| # | Message | Direction | Route | Endpoint | Agent | Ingest |
|---|---|---|---|---|---|---|
| 1 | `EnrollmentRequest` → `EnrollmentResponse` | agent → ingest | online | `/v1/enroll`, no client cert | done (key reuse, refused token after revocation) | done (multi-use tokens, revoked-key refusal) |
| 2 | `RenewalRequest` → `EnrollmentResponse` | agent → ingest | online | `/v1/renew`, mTLS | done (expiry re-enrollment) | done |
| 3 | `Heartbeat` (health, P12) | agent → ingest | online | `/v1/heartbeat`, mTLS | done (health: openvibes-agent #17) | done (health: openvibes-platform #45) |
| 4 | `FindingBatch` → `DeliveryAcknowledgement` | agent → ingest | online | `/v1/findings`, mTLS | done (`rejected_findings`) | done (per-finding refusal) |
| 5 | `PlatformError` (`identity_revoked`) | ingest → agent | online | 401/403 body on any mTLS call | done | done |
| 6 | `RuleBundleRequest` → `SignedRuleEnvelope` (rule bundles) | agent → distribution | online | `/v1/rule-bundle` on the distribution service (default port 18424), mTLS | done (P20 project sets and 410: openvibes-agent #74) | done (openvibes-distribution; P20 410: openvibes-platform #283) |
| 7 | `FindingExport` file | agent → file → ingest | local-only | file import | done | done (`openvibes-admin import`, openvibes-platform #34) |
| 7a | `InventoryExport` file | agent → file → ingest | local-only | file import | done | done (`openvibes-admin import`, openvibes-platform #34) |
| 11 | `InventoryChanges` (gzip), `PlatformError` `inventory_resync` | agent → ingest | online | `/v1/inventory/changes`, mTLS; 409 resync | done (gzip, fallbacks; openvibes-agent #16) | done (openvibes-platform #42) |
| 12 | `FindingChanges` (gzip), `PlatformError` `findings_resync`; heartbeat `match_sha256` | agent → ingest | online | `/v1/findings/changes`, mTLS; 409 resync (also on heartbeat) | done | done (openvibes-platform #71) |
| 13 | `AlarmBatch` (P14), `process_event` rules | agent → ingest | online | `/v1/alarms`, mTLS | done (eBPF, audit fallback; v0.2.6) | done |
| 14 | `HostServices` (P15) | agent → ingest | online | `/v1/services`, mTLS | done (owners from the root-facts helper; v0.2.6) | done |
| 8 | Enrollment token | operator → agent | out of band | token file | done | done (issuance, single- and multi-use) |
| 9 | Platform CA bundle | operator → agent; installer → ingest | out of band; online | config file; `GET /v1/ca`, no client cert, checked by fingerprint | done | done (built-in PKI; `/v1/ca`, openvibes-platform #47) |
| 10 | Rule-signing trust keys | operator → agent | out of band | agent config | done (per rule set; the project's own key ships in the agent package, P20) | n/a |

Items 8–10 never travel over the agent protocol: they are provisioned at
install time. In particular, rule-signing keys are not distributed by the
ingest service, so a compromised ingest service cannot make agents trust new rules.

## Ingest Service Obligations Already Fixed by the Spec

The agent is built and tested against these; the ingest service must honour them.

- TLS 1.3, a server certificate chaining to the CA the agent is configured
  with, and client certificates issued by the platform CA.
- Complete the TLS handshake for any certificate the platform CA issued, and
  signal refusal at the HTTP level. Rejecting a revoked client during the
  handshake is not reliably detectable by the agent.
- Revocation is only a 401/403 carrying `PlatformError` with code
  `identity_revoked`. A bare 401/403 means "refused, keep your identity".
- Enrollment tokens have a number of uses (one by default; more for fleet
  tokens). A retry with the same token and a CSR for the same public key
  returns the same identity without consuming a use, unless that agent was
  revoked (401). A new key consumes a use; none left, expired, or revoked
  is 401.
- Renewals must be issued for the requesting agent's `agent_id`.
- Findings are acknowledged per ID once durably stored, including duplicates
  of findings stored earlier; delivery is idempotent on `finding_id`. A
  finding refused permanently is acknowledged too and listed in
  `rejected_findings` with a reason; one finding never fails its batch.
- A heartbeat may carry the OS-reported `hostname`; ingest stores the latest
  present value as an operator label and never uses it for authorisation.
- Never answer with a redirect; agents treat 3xx as a rejected request.
- Validate every request against the V1 limits before trusting it.

## Paired Milestones

Each milestone lists both sides. It is complete when both sides are done and
a real agent passes against a real ingest service, not only against mocks.

### P0: Contract source (this repository)

- [x] Move the wire contracts from the agent repository into `spec/`.
- [x] JSON Schema (draft 2020-12) for every specified message
  (`schemas/v1/`).
- [x] Shared fixtures: valid and invalid examples per message
  (`fixtures/v1/`), checked against the schemas by `tools/validate.py` in CI.
- [x] One-off cross-check: the agent's Rust types accept every valid fixture
  and reject every invalid one. It found and fixed one gap (`rule_version: 0`
  was accepted in findings).
- [x] Agent CI runs that cross-check on every change: the agent pins this
  repository as its `protocol/` submodule and tests every fixture against its
  contract types.
- [x] Ingest service tests use the same fixtures (`openvibes-platform` pins
  this repository as `protocol/`). Both sides share `openvibes-core` types,
  so these tests cannot catch a divergence between them; the schemas and
  `tools/validate.py` are the independent check.

### P1: Online ingest

- Agent: done (enrollment, heartbeat, mTLS delivery, retries).
- [x] Ingest service: `/v1/enroll`, `/v1/heartbeat`, `/v1/findings`, durable
  storage before acknowledging, request limits (`openvibes-platform`
  sub-project 1).
- [x] Ingest service: store an optional heartbeat `hostname` as the agent's
  latest operator label, never as identity.
- [x] Platform: CA and token issuance.
- [x] Cross-repository integration test: a real agent enrolls, delivers a
  finding once, and reconnects after restart (`scripts/integration-agent.sh`,
  in platform CI).

### P2: Identity lifecycle

- Agent: done (renewal at two thirds of the lifetime, revocation recovery).
- [x] Ingest service: `/v1/renew`; revoking an agent returns `identity_revoked` on
  its next request.
- [x] Integration test: renew, revoke, re-enroll with a new token.

### P3: Local-only route

- [x] Agent: standalone mode when no platform is configured; no network use.
- [x] Specify the export file format: `FindingExport`, the findings of one
  delivery batch plus `install_id`, optional `agent_id` and `hostname`.
  Unsigned in version 1; export consumes the exported findings.
- [x] Agent: `export` command writing that format (plus `InventoryExport`).
- [x] `InventoryExport` carries optional `os` and `running_kernel`; import
  rules specified (P3b).
- [x] Platform: `openvibes-admin import` stores export files as imported
  hosts (findings, and inventories with `os` matched for vulnerabilities);
  spec `openvibes-platform/docs/specs/2026-09-27-file-import-design.md`
  (openvibes-platform #34, #35).

### P4: Rule distribution

- [x] Specify how agents fetch signed rule bundles: `RuleBundleRequest` to
  `/v1/rule-bundle` on the distribution service (default port 18424), one
  request per configured rule set before each scan, `204` when nothing is
  newer.
- [x] Agent: fetch, verify, persist through the existing `RuleStore`.
- [x] Distribution service: a separate platform service, not the ingest service,
  serves bundles signed offline and never holds the signing key. The agent
  pulls from it over mTLS with the same client identity.

### P5: Review follow-up (2026-09-24)

Decided after the cross-repository review. Done in agent `3f8fc10` and
platform `931d365`.

- [x] Agent: store the host key before the first enrollment attempt and reuse
  it until enrollment succeeds.
- [x] Agent: never enroll again with the token of a revoked identity.
- [x] Agent: when the certificate has expired by the local clock, delete the
  identity (keep the queue) and enroll with the token file.
- [x] Agent: read `rejected_findings`; remove every acknowledged finding and
  count the rejected ones by reason.
- [x] Agent: refuse U+0000 in every text field.
- [x] Agent: an inventory over either limit is reported and skipped; finding
  export files are written regardless.
- [x] Ingest: answer a batch finding by finding (`future_observation` beyond
  1 hour, `retention_expired`, `out_of_range`, `unstorable`); never fail a
  batch for one finding.
- [x] Ingest: a same-key retry for a revoked agent is 401.
- [x] Integration test: expired-certificate re-enrollment runs with the real
  agent (`scripts/integration-agent.sh`). The lost-response retry and the
  future-dated finding are covered by each side's own tests (agent
  `tests/enrollment.rs`, platform `tests/delivery.rs`).

### Review follow-up, remaining (2026-09-24)

- [x] Spec: a heartbeat's `agent_id` must be the authenticated agent's (400
  otherwise); enrollment and heartbeat cadence stated.
- [x] `tools/validate.py`: every invalid fixture fails with exactly one
  schema error.
- [x] Agent: delivery batches stay under the 1 MiB document limit (sized by
  bytes as well as count).

### P6: Findings name their rule set (user, 2026-09-24)

- [x] Spec and schema: `Finding.rule_set_id` (optional in v1 for earlier
  senders; scanners always send it).
- [x] Agent: set `rule_set_id` from the verified bundle that produced the
  finding (agent `ed5cbb1`).
- [x] Ingest: store it; current state per agent, rule set, and rule
  (platform `3e21065`, migration 5; the integration test checks the real
  agent's findings).

### P7: Heartbeats report enabled collectors (user, 2026-09-24)

- [x] Spec: `Heartbeat.capabilities` names the enabled features; version 1
  defines `collector.processes`, `collector.packages`, `collector.ports`;
  readers ignore unknown identifiers. Fixture `valid-collector-capabilities`.
- [x] Agent: optional `collectors` setting; run only those; report them as
  capabilities (agent `e0f4240`).
- [x] Ingest: stores the list per agent (`agents.capabilities`), and a
  changed list at once (platform `149bda7`).

### P8: Inventory reports for vulnerability matching (user, 2026-09-25)

- [x] Spec and schema: `InventoryReport` on `POST /v1/inventory` (os-release
  `id` and `version_id`, up to 10,000 packages, on change only); heartbeat
  capability `inventory.packages`. Fixtures `inventory-report/*`.
- [x] Agent: os-release collector; send on change; retry on failure
  (openvibes-agent #7).
- [x] Ingest: store compactly; notify the vulnerability service
  (openvibes-platform #17).

- [x] Larger inventories: up to 50,000 packages and 8 MiB per inventory
  (M1 limits review, 2026-09-27); a refused inventory is not resent until it
  changes. Spec `openvibes-platform/docs/specs/2026-09-27-inventory-limits-design.md`.

### P9: Running kernel in inventory reports (user, 2026-09-25)

A kernel fix counts only once the host runs it; until a reboot the platform
shows "fix installed, reboot needed".

- [x] Spec and schema: optional `running_kernel` (`uname -r`) in
  `InventoryReport`, part of the content that decides whether to send.
- [x] Agent: report the running kernel (openvibes-agent #8).
- [x] Platform: store it; reboot-needed state for kernel advisories
  (openvibes-platform #20).

### P10: dpkg source packages (user, 2026-09-25)

Debian and Ubuntu vulnerability data (OSV.dev) names source packages; the
platform matches dpkg hosts by source (platform spec
`2026-09-25-osv-distributions-design.md`).

- [x] Spec and schema: optional `source` and `source_version` on
  `InstalledPackage` (dpkg only).
- [x] Amended 2026-09-25: `source` for RPM too (the `SOURCERPM` name):
  Rocky Linux's OSV data names source RPMs (checked against a real Rocky
  9.8 system: 15 of dnf's 40 advisories named only source packages).
- [x] Agent: the dpkg collector reports them (agent #11).
- [x] Agent: the RPM collector reports `source` (openvibes-agent `15c966e`,
  2026-09-25).
- [x] Platform: stores them and matches by source (Rocky and dpkg by source,
  AlmaLinux by binary; `openvibes-vulns` tests `osv_import`).

### P14: Threat alarms, Linux process lineage (user, 2026-09-28)

Agents watch process starts through the kernel audit system
(`CAP_AUDIT_READ` only), evaluate `process_event` rules, and send
collapsed, masked alarms; the platform stores them with triage and
suppressions. Spec
`openvibes-platform/docs/specs/2026-09-28-threat-alarms-design.md`.

- [x] Spec and schema: `AlarmBatch` on `POST /v1/alarms`, `kind` and
  `programs` on rules, the `event` binding, CEL subset v2 and its vectors
  (`vectors/cel-subset-v2.json`).
- [x] Adversarial pass (board #24): masking rules widened (shell flag
  clusters, busybox/su/runuser, `-p` program words, flag and `NAME`
  suffixes, headers, pairs, URLs anywhere) with a known-gaps list; bounds
  for every `event` string; literal limit in decoded bytes.
  Wrapper scripts (`sudo sh -c`, `sudo su - app -c`) masked in any
  process's arguments.
- [x] `process.euid` and `AlarmProcess.euid` beside the real `uid`
  (reviewer on 2b; setuid execs such as `sudo`).
- [x] eBPF process watcher: health.alarms.source and fallback (spec openvibes-agent docs/specs/2026-10-08-ebpf-process-watcher-design.md) (openvibes-agent #56, #57; openvibes-platform #211)
- [x] Agent health: `health.alarms` (collector outcome, dropped events
  and alarms, pending, `platform_unsupported`, rule counts). (openvibes-agent #32)
- [x] Agent: collector, process table, rules, masking, delivery (plan 2;
  before the platform, which takes its wire types from `openvibes-core`). (openvibes-agent #21, #32)
- [x] Platform: store, ingest, console API (plan 3). (openvibes-platform #117, #124, #127, #128)
- [x] Console UI: Alarms screen, detail, suppressions (plan 4). (openvibes-platform #130, #132)
- [x] CEL budget per process start across the rules of restricted rule
  sets (50,000 operations; unrestricted sets keep per-rule limits),
  `events_budget_cut_total` in health, and the agent-built
  `openvibes-agent`/`evaluation.cut` alarm (board #105; step 1 of own
  rules, platform #151). (openvibes-agent #40)
- [x] Restricted rule sets see masked command lines and need a capped
  `programs` prefilter (8 per rule, 32 distinct per set), refused by the
  agent per rule (the rest of own rules' step 1, platform #151). (openvibes-agent #42)

### P15: Assets v2, ports and services (user, 2026-10-01)

Agents report their listening sockets (servers only) and running systemd
services; the platform lists them per host and across the fleet. Port
owners need `CAP_DAC_READ_SEARCH`, which is opt-in (decision C: a
documented drop-in, not shipped enabled). Spec
`openvibes-platform/docs/specs/2026-10-01-assets-v2-design.md`.

- [x] Spec and schema: `HostServices` on `POST /v1/services`, `owners`
  (`complete`/`partial`), the services digest and its vectors
  (`vectors/services-digest.json`), limits.
- [x] Agent: collector, delivery, the opt-in drop-in (board #99). (openvibes-agent #37)
- [x] Platform: store, ingest, console API and UI (board #100). (openvibes-platform #145, #146, #149)

### P12: Agent health and the rotating queue (user, 2026-09-27)

Heartbeats carry an optional `health` report, and a full agent queue drops
its oldest findings (counted) instead of refusing new ones. Spec
`openvibes-platform/docs/specs/2026-09-27-agent-health-design.md`.

- [x] Spec and schema: `Heartbeat.health`, fixtures `heartbeat/*health*`.
- [x] Agent: health report, rotating queue, durable dropped and rejected totals
  (openvibes-agent #17).
- [x] Platform: store the latest report; Healthy / Degraded / Offline /
  Unknown with reasons in the admin CLI and the console API
  (openvibes-platform #45).

### P11: Inventory changes and compression (user, 2026-09-27)

After the first full inventory an agent sends only what changed, both
gzip-compressed; the platform always holds the complete list and checks
every change set against the agent's fingerprint (spec
`openvibes-platform/docs/specs/2026-09-27-inventory-changes-design.md`).

- [x] Spec and schema: `InventoryChanges` on `POST /v1/inventory/changes`,
  `inventory_resync`, the inventory fingerprint and its test vectors
  (`vectors/inventory-fingerprint.json`), gzip on both inventory endpoints.
- [x] Agent: fingerprint, change sets, gzip, fallbacks (409, 404, over half,
  uncompressed for a platform before P11) (openvibes-agent #16).
- [x] Platform: gzip bodies, apply change sets under the host lock
  (openvibes-platform #42).

### P13: Fewer repeat findings: match start and end (user, 2026-09-28)

Agents report when a rule match starts, changes and ends instead of on every
scan; the platform keeps the current set and checks each change set against
the agent's match digest (spec
`openvibes-platform/docs/specs/2026-09-28-finding-matches-design.md`).

- [x] Spec and schema: `FindingChanges`, `findings_resync`, the match digest
  and its vectors (`vectors/match-digest.json`), heartbeat `match_sha256`,
  `health.matches_truncated`.
- [ ] Platform: store changes, digest check and replace, heartbeat resync,
  match status (Matching, Fixed, Stale, Seen while offline) in the console. Done (openvibes-platform #71): store, digest check and replace, heartbeat resync;
  left: the console shows only a `fixed <date>` badge, not Matching, Stale or Seen while offline.
- [x] Agent: match table, change sets, transients, 409 and 404 fallbacks. (openvibes-agent #20)

## Open Questions

1. ~~**Export provenance.**~~ Decided 2026-09-23: version 1 exports are
   unsigned; the ingest service stores imports as imported and unauthenticated.
   Signing by enrolled agents may come in a later schema version.
2. ~~**Local-only identity.**~~ Decided 2026-09-23: a random `install_id`
   generated once per installation, plus `agent_id` when enrolled and the OS
   hostname for operators. Other host facts wait for question 3.
3. **Inventory upload.** Packages decided: on the local-only route they
   leave the agent as an `InventoryExport` file (2026-09-23); online they go
   as `InventoryReport` on `POST /v1/inventory` (P8, 2026-09-25), then as
   change sets (P11). Other fact families are still open.
4. ~~**Rule-set assignment.**~~ Decided 2026-09-23: local. Each agent's
   configuration names its rule sets and their trusted keys; the agent asks
   the distribution service for exactly those. Extended 2026-10-14 by P20: the
   agent also adds the project's own sets, and the distribution service may
   answer 410 for an assignable one.
5. ~~**Distribution service address.**~~ Decided 2026-09-23: configured as
   `distribution_url`, default port 18424, same platform CA and client
   certificate as ingest.
6. **Trust-root rotation.** How rule-signing keys and the platform CA are
   rotated without reinstalling agents.
# P17 — Detection explanations

- [x] Optional bounded `detection` schema and positive/negative fixtures.
- [x] Agent: original evaluation trace, bundle identity, masked event inputs,
  changed-match comparison and bounded delivery, including offline export. (openvibes-agent #50)
- [x] Platform: persist original evidence, resolve historical rule content,
  scoped finding/alarm detail and rule drill-down. (openvibes-platform #191)

# P18 — ATT&CK mapping on rules (user, 2026-10-09)

Rules carry optional MITRE ATT&CK tactic/technique pairs; the console shows
coverage as a matrix with a kill-chain view. Spec
`openvibes-platform/docs/specs/2026-10-09-attack-coverage-design.md`.

- [x] Spec and schema: optional `attack` on a rule, fixtures.
- [x] Agent: `openvibes-core` `Rule.attack` (kept on round trip, ignored
  by evaluation), so the platform's drafts do not drop it.
- [x] Rules: map the baseline and alarm sets; checkers refuse unknown IDs.
- [x] Platform: ATT&CK data file, coverage endpoint, Coverage page, chips,
  rule editor picker.

# Rule explain and check text (user, 2026-10-20)

Rules carry optional `explain` and `check` text (at most 600 characters
each) for the console's alarm page. Metadata for people; agents ignore it.

- [x] Spec and schema: optional `explain` and `check` on a rule, fixtures.
- [ ] Agent: `openvibes-core` `Rule` keeps them on round trip (optional; the
  agent does not need them to load a rule set).
- [x] Platform: index them from verified bundles; show them on the alarm page.

# P19 — Hardening facts and the fact catalog (user, 2026-10-09)

Configuration hardening per OS with our own scanner: curated, typed facts
from the agent package's root helper, judged by signed CEL rules. Spec
`openvibes-platform/docs/specs/2026-10-09-hardening-rules-design.md`.

- [x] Contract: fact catalog (`vectors/fact-catalog.json`, existing and
  P19 facts), hardening fact rules (always present, unset values,
  unavailable sources, encodings, privacy), root-facts file limit.
- [x] Agent: the `hardening` collector in the root-facts helper; the agent
  merges its facts and reports the collector; a catalog test (no fact
  outside it).
- [x] Rules: `hardening/linux-l1` with cases; checker pin and allowlist
  from the catalog (`-l2` still to come).
- [ ] Platform: Setup/Update publish the sets, per-group L1/L2 switches,
  host page (done: openvibes-platform #283, #284); the rule editor lists
  facts from the catalog (todo).

# P20 — Rule-set assignment: "not assigned" (user, 2026-10-14)

The agent package knows the project's own rule sets and their key; the
platform switches the assignable ones (hardening L1, L2) per asset group
by answering `410` per host. Spec
`openvibes-platform/docs/specs/2026-10-14-rule-set-assignment-design.md`.

- [x] Contract: `410` on `/v1/rule-bundle`, health `rule_sets[].state`
  `not_assigned`, `vectors/project-rule-sets.json` (table and cases).
- [x] Agent: compiled-in project sets added with a `distribution_url`, a
  quiet `404` for them on first use, `410` for assignable ones, health.
- [x] Rules: the RPM ships `hardening-linux-l1`.
- [x] Platform: assignment tables and audit, distribution `410`, ingest
  closes findings on `not_assigned`, Setup/`rules-apply` publish the
  hardening sets, console switches.

# P21 — Signed feed for a mirror or an air-gapped import (user, 2026-10-30)

The platform's vulnerability data (Fedora, OSV, KEV, EPSS, NVD, EUVD) can come
from a signed feed built by `openvibes-feed`, served by a site's own mirror or
carried in as a tar. No agent change and no change to schema version 1's
agent messages. Spec `spec/feed-v1.md`; design
`planning/airgap-feed-spec-2026-10-30.md` (project files).

- [x] Contract: `spec/feed-v1.md`, `schemas/v1/feed-envelope` and
  `feed-manifest`, fixtures, `vectors/feed-signature.json`,
  `vectors/feed-verification.json` and `vectors/feed-files.json`, reference verifier in `tools/validate.py`.
- [x] Slim NVD: optional `os` list (every affected operating system, so a reader
  can use the ones it understands) and the per-field limits as a table,
  `vectors/feed-slim-nvd.json` (user, 2026-10-31).
- [ ] Platform: verifier, trust keys (`feeds trust`), `feeds import-bundle`.
- [ ] `openvibes-feed`: builder, `bundle`, timer, package.
- [ ] Platform: `feed_mirror_url` in the vulns service and console settings.
- [ ] Console: "vulnerability data as of ..." and stale warning.

# P22 — Windows programs and version in inventories (user, 2026-11-08)

The Windows agent preview (openvibes-agent #116, ruling #115) reports the
programs Apps and Features lists and the Windows version, so a Windows host
shows its software in the console. Package `manager` `windows`; `os` id
`windows` with version `10.0.<build>.<UBR>`. No vulnerability matching for
Windows yet: the platform shows that it has no Windows feed.

- [x] Contract: `manager` `windows` in `InventoryExport` and
  `InventoryReport`, the Windows `os`, fixtures `valid-windows.json`.
- [ ] Agent: registry collectors (openvibes-agent #119).
- [ ] Platform: accept and show Windows inventories (openvibes-platform #532).

# P23 — Agent packages served by the platform (user, 2026-12-06)

Each platform release carries the agent packages it was tested with
(platform decision #706, replacing the agent-package store of the offline
install design), and the distribution service serves them as signed files:
`GET /v1/agent-packages/SHA256SUMS` and `/v1/agent-packages/{name}`, with the
agent client certificate or, for a first install, the enrollment token as
HTTP Basic. No new JSON message and no schema change.

- [x] Contract: "Agent Packages (P23)" in `spec/contracts-v1.md`.
- [ ] Platform: bundle the pinned agent release in the platform RPM and
  serve it (openvibes-platform #388).
- [ ] Agent: `openvibes-agent-install` downloads from the platform
  (openvibes-platform #391); the updater (#393) uses the same paths.

