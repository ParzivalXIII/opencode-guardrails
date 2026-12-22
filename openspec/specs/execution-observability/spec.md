# execution-observability Specification

## Purpose

Persist bounded, minimal operational state for recent sessions and expose an accurate read-only status interface so enforcement activity, quality findings, and plugin health are immediately observable.

## Requirements

### Requirement: Bounded chronological event ring
The plugin SHALL persist a chronological event ring in native plugin storage with retention limits of 512 events and 1 MiB of serialized ring data (whichever is reached first), evicting the oldest eligible events first, and SHALL enforce these limits even under simultaneous session activity by serializing conflicting state updates.

#### Scenario: Entry-count rotation
- **WHEN** the number of retained events exceeds 512
- **THEN** the oldest events are evicted until the ring is within the limit and the ordering of remaining events is chronological

#### Scenario: Serialized-size rotation
- **WHEN** the serialized ring would exceed 1 MiB before reaching 512 events
- **THEN** the oldest events are evicted until the serialized size is within the limit

#### Scenario: Concurrent updates do not lose events
- **WHEN** multiple sessions record events concurrently
- **THEN** conflicting updates are serialized so no accepted event is lost and limits are still enforced

### Requirement: Latest session snapshots with retention
The plugin SHALL maintain a `latestBySession` structure with the latest state for recent sessions — session id, last activity timestamp, activation status, last tool observed, most recent enforcement decision, most recent quality-check outcome, and outstanding warnings — retaining at most 64 snapshots and evicting snapshots last active more than 7 days ago.

#### Scenario: Snapshot count eviction
- **WHEN** snapshots exist for more than 64 sessions
- **THEN** the oldest-inactivity snapshots are evicted until at most 64 remain

#### Scenario: Snapshot expiry
- **WHEN** a snapshot's last activity is older than 7 days
- **THEN** it is evicted on the next state maintenance pass

### Requirement: State survives service restart
All persisted state SHALL live in native plugin storage so that recent events and session snapshots are recoverable after an OpenCode service restart.

#### Scenario: Recovery after restart
- **WHEN** the OpenCode service is restarted after events and snapshots were recorded
- **THEN** the persisted events and snapshots are still present and the status interface reports the plugin active again

### Requirement: No sensitive data retention
Persisted events and snapshots SHALL NOT retain full prompts, complete tool arguments, complete tool outputs, file contents, secrets, API keys, or credentials — only the minimum operational metadata for diagnostics.

#### Scenario: Recorded state contains no sensitive payloads
- **WHEN** enforcement decisions and check outcomes are persisted
- **THEN** the stored records contain identifiers, targets (relative), outcomes, and short summaries only, with no prompt text, tool output bodies, file contents, or credential material

### Requirement: Status interface reports activation and policy state
The plugin SHALL register a native tool named `guardrails_status` that reports plugin version, OpenCode runtime version, activation status (`active`, `inactive`, or `unhealthy` with reason), policy version, and the registered enforcement hooks — without exposing command arguments, prompts, or file contents.

#### Scenario: Healthy status report
- **WHEN** `guardrails_status` is invoked while the plugin is active
- **THEN** it returns accurate versions, status, policy version, and the hook list actually registered

### Requirement: Status interface reports findings, warnings, and usage
The status interface SHALL also report configured policy categories, recent enforcement violations, recent quality-check findings, external-tool availability warnings, current usage counters (event count and serialized bytes, snapshot count, violation count), and state retention/storage limits — with no prompt text, command arguments, or file contents exposed.

#### Scenario: Findings and warnings are visible without sensitive data
- **WHEN** violations, check findings, or availability warnings have been recorded and `guardrails_status` is invoked
- **THEN** each appears as a short summary with identifiers, and no prompt, command argument, or file content is included

#### Scenario: Usage counters reflect retention state
- **WHEN** events, snapshots, or violations are recorded and then read back through `guardrails_status`
- **THEN** the reported counts and serialized byte totals match the persisted state, enabling retention-limit verification without external tooling

#### Scenario: Unhealthy status is never reported as active
- **WHEN** `guardrails_status` is invoked after activation or registration failure
- **THEN** it reports `unhealthy` (or `inactive`) with the failure reason and never claims active enforcement

### Requirement: Status interface is read-only
Invoking `guardrails_status` SHALL NOT mutate any persisted state.

#### Scenario: Status tool is read-only
- **WHEN** `guardrails_status` is invoked repeatedly
- **THEN** no stored state changes as a result of invoking it

### Requirement: Observational event stream is not an enforcement mechanism
Public server events consumed via native event subscription SHALL be treated as observational only; a missed or dropped event SHALL never permit an otherwise prohibited action, and enforcement outcomes SHALL be sourced from the tool and permission hooks.

#### Scenario: Event stream gap does not weaken enforcement
- **WHEN** the subscribed public event stream is interrupted or events are missed
- **THEN** policy enforcement behavior for subsequent operations is unchanged
