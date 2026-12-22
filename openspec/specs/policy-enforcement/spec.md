# policy-enforcement Specification

## Purpose

Provide deterministic, auditable enforcement of explicitly configured tool, permission, and filesystem policies at OpenCode's native interception points, with structured violation records and actionable rejections that fail closed on ambiguity or error.

## Requirements

### Requirement: Permission evaluation decisions
The plugin SHALL evaluate configured permission policies through the native permission evaluation hook, inspecting the action and associated resources, and SHALL apply deterministic `allow`, `ask`, or `deny` outcomes with a useful message attached. Explicit native permission denials made by OpenCode before the hook runs SHALL be respected and never overridden.

#### Scenario: Hook escalates an allowed action to ask
- **WHEN** a configured rule maps an action/resource pair to `ask` and the native evaluation would allow it
- **THEN** the evaluation effect is changed to `ask` with the rule's remediation message, and a structured event recording the decision is persisted

#### Scenario: Explicit native deny is respected
- **WHEN** OpenCode has already denied an operation through an explicit configured deny rule
- **THEN** the plugin does not interfere with the denial and does not record a duplicate plugin decision as its own

### Requirement: Pre-execution file-operation inspection
For supported tools with identifiable path inputs (native write, edit, and patch operations), the plugin SHALL validate target paths against protected-path rules before execution. A violating operation SHALL be rejected with a message containing the rule identifier, the affected target, and actionable remediation, and the canonical structured violation record `{ruleId, target, remediation, overrideRequired}` SHALL be persisted in plugin storage.

#### Scenario: Write to a protected path is rejected
- **WHEN** a supported file-modification tool targets a path matched by a protected-path rule
- **THEN** the tool call is rejected before execution, the rejection message includes the rule id, target, and remediation, and a structured violation record is persisted

#### Scenario: Allowed path proceeds with a recorded decision
- **WHEN** a supported file-modification tool targets a path with no matching violation
- **THEN** execution proceeds unchanged and the allow decision is recorded as a structured event

#### Scenario: Override semantics are honored
- **WHEN** a violation is marked `overrideRequired: false` it is a hard denial, and when marked `overrideRequired: true` escalation uses only the native OpenCode permission flow where supported
- **THEN** no unofficial bypass or override mechanism exists in the plugin

### Requirement: Canonical violation record persistence
Before any rejection or escalation is returned, the plugin SHALL persist a canonical structured record `{ ruleId, target, remediation, overrideRequired }` plus timestamp, session, and tool identifiers to a dedicated bounded store in plugin storage (oldest records evicted first), and that store SHALL be the read path for "recent enforcement violations" in the status interface and for acceptance evidence. The event feed may mirror a summary but does not replace the canonical record.

#### Scenario: Violation record is queryable after rejection
- **WHEN** an operation is rejected by a policy rule
- **THEN** the canonical record with all required fields is present in plugin storage and appears in the status interface's recent violations

#### Scenario: Violation store stays bounded
- **WHEN** violations accumulate beyond the configured record limit
- **THEN** the oldest records are evicted and the store remains within its count and serialized-size limits

### Requirement: Path safety evaluation
Path evaluation SHALL normalize and resolve relative and absolute paths, `../` traversal, symlinks, and non-existent targets against the actual session working directory supplied by the runtime. An unresolved path SHALL NOT bypass a protected-path rule: resolution failure on a protected operation SHALL result in rejection or escalation.

#### Scenario: Traversal escaping into a protected path
- **WHEN** a tool input contains a relative path with `../` segments that resolves into a protected path
- **THEN** the resolved path is matched against the rule and the operation is rejected

#### Scenario: Symlink to a protected target
- **WHEN** a path inside the session directory resolves through a symlink to a protected file
- **THEN** the resolved real path is used for matching and the operation is rejected

#### Scenario: Non-existent target under a protected directory
- **WHEN** the target file does not exist but its resolved location is inside a protected path
- **THEN** the operation is still rejected

#### Scenario: Resolution failure fails closed
- **WHEN** a protected-path operation's target cannot be resolved to a concrete path
- **THEN** the operation is rejected or escalated rather than allowed

### Requirement: Policy engine failure semantics
An exception thrown during policy evaluation SHALL fail closed for the affected operation by rejecting it, and the failure SHALL be recorded as a structured event. An invalid policy configuration SHALL never result in partially active or permissive rules.

#### Scenario: Evaluation exception rejects the operation
- **WHEN** the policy engine throws while evaluating an operation
- **THEN** the operation is rejected, an event with an infrastructure/error outcome is persisted, and other hooks remain registered

### Requirement: Narrow shell-command restrictions
Destructive shell patterns SHALL be enforced only through the native permission evaluation mechanism using explicitly declared rules. Each rule SHALL declare its match semantics (literal substring or regex, case sensitivity), its effect (`deny` or `ask`), and its `overrideRequired` value; `deny` SHALL be used only for pre-approved narrow literal patterns, and pattern-based or ambiguous destructive behavior SHALL be configured as `ask`.

#### Scenario: Command matching an explicit deny rule
- **WHEN** a shell action contains a narrow literal pattern configured with `deny`
- **THEN** the permission evaluation is denied with the rule's message and a structured event and violation record are persisted

#### Scenario: Ambiguous destructive pattern escalates
- **WHEN** a command matches a pattern-based rule configured with `ask`
- **THEN** the outcome is native escalation to `ask` with the rule's message, not a silent allow or an invented hard deny

### Requirement: No claimed shell security boundary
Unconfigured patterns SHALL retain native behavior, and the plugin SHALL NOT claim regex matching is a security boundary or claim sandbox-level security.

#### Scenario: Unconfigured pattern keeps native behavior
- **WHEN** a command matches no configured shell rule
- **THEN** the plugin makes no change to the native permission decision

### Requirement: Structured violation event schema
Enforcement outcomes SHALL be persisted as events containing `timestamp`, `sessionId`, `eventType`, `tool`, `agent`, `ruleId` (optional), `target` (optional, relative), `outcome`, and `summary`, without retaining prompts, full tool arguments, full outputs, file contents, or secrets.

#### Scenario: Violation event content
- **WHEN** an enforcement decision is recorded
- **THEN** the persisted event contains the required fields with a short summary, and contains no prompt text, file contents, or credential material
