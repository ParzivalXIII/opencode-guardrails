# plugin-activation Specification

## Purpose

Guarantee the guardrails plugin is discovered, validated, and registered as a complete unit on the target OpenCode v2.6.6 server, and that it reports honest activation health — never advertising active enforcement when registration or policy loading failed.

## Requirements

### Requirement: Global discovery and full activation
The plugin SHALL be installed under the global OpenCode plugin directory and load inside the existing v2.6.6 background server process. On successful activation it SHALL register every required enforcement hook, the read-only status interface, and record exactly one structured activation log entry **per active location** containing the plugin id, plugin version, policy version, and the names of registered hooks.

#### Scenario: Successful activation after install and restart
- **WHEN** the plugin is installed globally and the OpenCode service is restarted with a valid policy configuration
- **THEN** the server log contains exactly one structured activation entry per active location listing the plugin id, plugin version, policy version, and registered hooks, and the status interface in each location reports `active` with the same hook list

#### Scenario: Plugin runs inside the existing server process
- **WHEN** the plugin activates
- **THEN** no sidecar service, daemon, worker, or additional resident process is created, and only transient check subprocesses may be spawned

### Requirement: Fail-closed registration semantics
If policy loading, validation, or any hook registration fails, the plugin SHALL NOT report an active state: enforcement registrations created before the failure SHALL be disposed, and enforcement SHALL NOT be partially active or permissive.

#### Scenario: Partial hook registration failure
- **WHEN** one of several required hooks throws during registration
- **THEN** enforcement registrations created before the failure are disposed, `guardrails_status` remains invocable and reports `unhealthy` with the failure reason, and the plugin never reports `active`

#### Scenario: Invalid policy configuration blocks enforcement activation
- **WHEN** the policy configuration file is malformed or fails validation at startup
- **THEN** no enforcement hooks are activated with partial or permissive rules, the plugin reports `unhealthy` with a configuration error, and an activation failure is logged

### Requirement: Health states defined
Health states SHALL be defined as: `active` (all required hooks registered and enforcing), `unhealthy` (activation attempted and failed; a reason is recorded), `inactive` (plugin loaded but enforcement intentionally not activated, with no error). The status interface SHALL be retained when enforcement registration fails.

#### Scenario: Enforcement intentionally off reports inactive
- **WHEN** the policy configuration sets `enforcement: "off"`
- **THEN** no enforcement hooks are registered, `guardrails_status` reports `inactive` with that reason and no error, and the loaded policy version is still reported

### Requirement: Load failure distinguishable from enforcement failure
A failure before the status interface registers SHALL be distinguishable by the absence of an activation entry and of the status tool plus a server-side load error — never by any signal suggesting enforcement.

#### Scenario: Load failure is distinguishable from unhealthy enforcement
- **WHEN** the plugin fails before the status interface is registered (for example, a load or syntax error)
- **THEN** no activation entry and no `guardrails_status` tool exist and the server log carries the load error, so absence of evidence is never mistaken for active enforcement

### Requirement: Stable activation across reloads
The host may load plugins more than once per service start. Each successful activation SHALL emit exactly one structured activation entry, prior registrations SHALL be disposed by cleanup before any re-activation, and the registered hook count SHALL remain constant across reloads.

#### Scenario: Reload does not duplicate hooks
- **WHEN** the runtime reloads the plugin within one service process
- **THEN** the previous registrations are disposed first, exactly one activation entry is emitted per successful activation, and the hook count reported by the status interface is unchanged

### Requirement: Activation state is frozen until explicit restart
Policy configuration SHALL be loaded and validated at activation only. Changes to the policy configuration file SHALL NOT alter enforcement behavior until an explicit OpenCode service restart re-activates the plugin — including when the runtime hot-reloads the plugin without a process restart.

#### Scenario: Policy file edited while running
- **WHEN** an operator edits the policy configuration while the service is running
- **THEN** enforcement continues under the previously loaded policy version, the status interface keeps reporting that version, and the change takes effect only after an explicit service restart

#### Scenario: Hot reload without service restart keeps the activated policy
- **WHEN** the plugin runtime reloads the plugin (for example, after a watched-file event) without the service process restarting
- **THEN** the previously activated policy and policy version remain in force and the reload is logged as a frozen-policy reload

### Requirement: Accurate version and runtime reporting
The status interface SHALL report the plugin version, the OpenCode runtime version observed at activation, and the loaded policy version.

#### Scenario: Status reports versions
- **WHEN** the status interface is queried while the plugin is active
- **THEN** it returns the plugin version, the OpenCode runtime version, and the policy version that is actually enforced
