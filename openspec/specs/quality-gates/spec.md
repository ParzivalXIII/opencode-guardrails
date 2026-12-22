# quality-gates Specification

## Purpose

Run lightweight, configured quality checks after successful tool executions on reliably identifiable modified files, under strict resource limits, never blocking or failing the agent's work.

## Requirements

### Requirement: Check scope limited to identifiable modified files
Post-execution checks SHALL run only after successful executions (`execute.after` with completed status) and only when the modified file paths are reliably identifiable from the tool input — initially native write, edit, and patch operations. Files created or modified by arbitrary shell commands SHALL NOT be claimed as automatically detected.

#### Scenario: Successful native edit triggers applicable checks
- **WHEN** a native edit operation completes successfully on a file with configured applicable checks
- **THEN** only those checks run against that file in the session's working directory

#### Scenario: Shell-created files are not auto-detected
- **WHEN** a Bash command creates or modifies files
- **THEN** no automatic post-execution check is claimed for those files, and the outcome is recorded as skipped with unidentifiable modified files

#### Scenario: Failed execution runs no checks
- **WHEN** a tool execution ends in error
- **THEN** no quality checks are executed for it

### Requirement: Strict resource limits on external checks
Checks SHALL run with a default per-invocation timeout of 3 seconds, a maximum configurable timeout of 5 seconds, at most 1 concurrent external check process, bounded captured stdout/stderr, argument-array execution with `shell: false`, and no auto-fix or formatting commands that modify files.

#### Scenario: Timeout terminates the check
- **WHEN** a check exceeds its configured timeout
- **THEN** the process is terminated, a warning is recorded, and the original tool result is unaffected

#### Scenario: Concurrency limit skips instead of queuing
- **WHEN** a second automatic check would start while the single check slot is occupied
- **THEN** the additional check is skipped with a recorded warning and no execution backlog is created

#### Scenario: Oversized check output is bounded
- **WHEN** a check produces output beyond the capture bound
- **THEN** the captured output is truncated to the bound and the check result is still recorded

### Requirement: Non-blocking failure behaviour
Check failures SHALL never block agent continuation: linter findings are recorded and annotated (not treated as infrastructure failures), a missing binary produces a warning, a crashed process produces a warning, a failed invocation records an infrastructure warning, and a file with no applicable check is recorded as skipped without spawning a process.

#### Scenario: Missing configured binary does not block the operation
- **WHEN** a configured check executable is not present on the host
- **THEN** the original tool operation completes normally, a warning is recorded and exposed as an external-tool availability warning, and the check outcome is `warned`

#### Scenario: Linter findings are recorded, not fatal
- **WHEN** a configured linter reports findings for a modified file
- **THEN** the findings are recorded as quality findings (with concise attachment to the tool result where supported) and execution continues

#### Scenario: Check invocation infrastructure failure
- **WHEN** a check process cannot be spawned or exits with an infrastructure error
- **THEN** an infrastructure warning is recorded and the tool result is unchanged

#### Scenario: Configured-but-disabled check is surfaced as a warning
- **WHEN** the policy references a check whose binary is absent or unverified on the host
- **THEN** that check is never executed, an external-tool availability warning is recorded and exposed through the status interface, and operations remain unblocked

### Requirement: Full-repository sweeps excluded from automatic checks
Full-repository check sweeps SHALL NOT run automatically from any hook in this release; they may exist only as an explicit user-triggered operation, and `session.idle` SHALL NOT be used as an automatic sweep trigger.

#### Scenario: No automatic repository sweep
- **WHEN** a session becomes idle or any tool execution completes
- **THEN** no full-repository check sweep is executed automatically
