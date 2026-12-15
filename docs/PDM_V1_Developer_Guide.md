# PDM V1 — Developer Guide

**Process Dependency Model**  
**Tagline:** From signals towards causality.

> **Document status:** Developer Guide draft for PDM V1. This is an implementation-oriented guide based on the current architecture baseline. Exact source-file names, function names, build commands and test commands must be checked against the final release repository before publication. Where the repository structure has not been verified, this guide identifies the logical component to inspect rather than inventing a filename.

---

## 1. Purpose and audience

This guide is for developers who need to understand, build, test, debug or extend PDM.

It covers:

- The development model and major software responsibilities.
- The diagnostic data flow.
- The role of kernel evidence providers and capability resolution.
- How to add a new signal.
- How to add an enrichment source.
- Configuration, persistence, dashboard and diagnostic-knowledge considerations.
- Testing, security and release discipline.

PDM's operator workflow is documented in the User Guide. The architecture and design rationale are described in the Architecture Guide.

## 2. Development principles

### 2.1 Preserve the diagnostic pipeline

PDM's core pipeline is:

**Evidence → Signals → Patterns → Hypotheses**

New functionality should preserve the separation between collection, detection, correlation and interpretation. Avoid embedding hypothesis logic in a kernel provider or placing low-level collection details in the dashboard.

### 2.2 Prefer capability checks over kernel-version assumptions

Do not assume that a feature is available because the host reports a particular kernel version. Use the capability-management and provider-resolution mechanisms. A provider should be selected only when its prerequisites are satisfied.

### 2.3 Keep evidence traceable

When adding or changing diagnostic behaviour, preserve the relationship between the resulting signal, its contributing evidence and the process context. A diagnostic output that cannot be explained is difficult to validate and difficult for an operator to trust.

### 2.4 Keep V1 lightweight

PDM is designed as a lightweight process-diagnostics SDK with a local runtime database and embedded dashboard. Avoid introducing heavyweight external services or dependencies without a clear architectural reason.

### 2.5 Treat diagnostic output as a lead

A signal or hypothesis should describe what PDM observed and inferred. Do not turn a heuristic into a definitive root-cause claim. Do not describe a pattern-strength value as a probability unless the implementation and validation support that interpretation.

## 3. Source tree and component map

The following is a **logical component map**, not a verified exhaustive source-file inventory. Use the final repository to confirm exact paths and interfaces before changing code.

| Logical area | Responsibility | Known component/file references |
|---|---|---|
| Core/runtime orchestration | Initialisation and coordination of PDM runtime components | `pdm_core.c` is part of the codebase; capability checks were moved out of it. |
| Capability management | Detect relevant kernel/host capabilities | `pdm_capability_manager.c` |
| Provider registry | Register provider definitions and their requirements | `pdm_provider_registry.c` |
| Provider resolver | Select providers compatible with detected capabilities | `pdm_provider_resolver.c` |
| eBPF programs | Collect kernel evidence | Files under the BPF source area; `io_wait.bpf.c` is a known implementation file. |
| Signal detection | Convert evidence/resource observations into signal records | Confirm detector modules and dispatch points in the repository. |
| Pattern engine | Evaluate temporal relationships among signals | Confirm pattern engine source and thread lifecycle in the repository. |
| Diagnostic knowledge | Define signal meanings and signal relationships | `pdm_linux_diagnostic_knowledge.xml` |
| Persistence | Store events, signals, process/resource snapshots and health data | SQLite schema and database access modules; confirm filenames in the repository. |
| Dashboard/web server | Serve UI and diagnostic APIs | CivetWeb integration and packaged `web/assets/`. |
| Configuration | Runtime detector and database settings | `config.xml` |
| Launcher/package | Set working directory and start executable | `start-pdm.sh`, `bin/pdm_sdk` |

### 3.1 Establish the actual source map before coding

Before beginning a change:

1. Inspect the repository tree.
2. Find the existing implementation for the nearest related signal or provider.
3. Trace the call path from initialisation to runtime execution.
4. Identify the relevant data structures and database operations.
5. Identify the dashboard/API path if the new information must be presented.
6. Record the exact files and functions affected in the change description.

Do not create a parallel framework when an existing registration, dispatch or persistence path already serves the requirement.

## 4. Runtime and data flow

The high-level data flow is:

```text
Host capability discovery
          |
          v
Provider registry / resolver
          |
          v
Selected evidence providers
          |
          v
Kernel evidence and resource observations
          |
          v
Signal detectors
          |
          v
Signal records / SQLite
          |
          v
Pattern engine
          |
          v
Patterns and diagnostic knowledge
          |
          v
Hypothesis evaluation
          |
          v
Dashboard / API / CSV export
```

The diagram shows logical responsibilities. Confirm exact threading, scheduling and persistence boundaries in the final source.

### 4.1 Capability management and provider resolution

PDM separates capability discovery from provider selection:

- The capability manager determines which relevant host facilities are available.
- The provider registry contains provider definitions and requirements.
- The resolver chooses compatible providers based on the discovered capabilities.

When extending a provider:

- Declare its actual prerequisites.
- Ensure the capability manager exposes the required capability.
- Ensure the registry describes the provider correctly.
- Ensure resolver behaviour is deterministic and safe when a capability is absent.
- Ensure startup status makes unavailable providers diagnosable.

Do not silently select a provider and defer a predictable incompatibility to a runtime attach failure.

### 4.2 Evidence providers and eBPF

The BPF implementation uses libbpf and CO-RE/BTF-related facilities where supported. Existing implementation details include monitored-process tracking and ring-buffer-based event delivery.

A provider change should account for:

- BPF program loading and attachment.
- Required maps and map lifecycle.
- Event structure layout and userspace/kernel agreement.
- PID/TGID/TID semantics.
- Event loss and ring-buffer handling.
- Cleanup on shutdown and partial initialisation failure.
- Capability and permission requirements.

Do not assume that all supported kernels expose the same attachment types. In particular, the qualified RHEL 8.10 environment does not support `tp_btf`, while the RHEL 9 kernel family supports it. Use the provider resolver and available alternatives rather than hard-coding one attachment path.

## 5. Adding a new signal

A signal is a new diagnostic observation or condition derived from evidence or resource observations. Adding one is an end-to-end change; implementing a detector alone may not make the signal visible or diagnostically useful.

### 5.1 Signal implementation workflow

1. **Define the diagnostic meaning**
   - Give the signal a stable name.
   - Describe what condition it represents.
   - State what it does not prove.
   - Identify the process scope and expected lifecycle.

2. **Identify required evidence**
   - Specify the kernel event, resource observation or existing signal data required.
   - Identify the relevant fields and timestamps.
   - Determine whether the evidence already exists or new collection is required.

3. **Identify capability requirements**
   - Determine the kernel features, BTF information, tracepoints, kprobes or other mechanisms needed.
   - Check whether an existing provider can supply the evidence.
   - If a new provider is required, define its prerequisites and fallback behaviour.

4. **Implement or extend evidence collection**
   - Add or modify the BPF program/provider only where necessary.
   - Keep kernel/userspace event structures aligned.
   - Handle map creation, event delivery and cleanup.
   - Ensure the provider is registered and resolved through the existing mechanism.

5. **Implement the detector**
   - Consume the evidence through the established signal path.
   - Apply the defined threshold/window logic.
   - Handle repeated observations, resets, stale state and process exit.
   - Keep detector behaviour deterministic and testable.

6. **Add configuration**
   - Put tunable thresholds and windows in the runtime configuration where the existing design expects them.
   - Define safe defaults.
   - Validate missing, malformed, zero and out-of-range values.
   - Do not introduce unexplained hard-coded thresholds.

7. **Persist the signal if required**
   - Reuse the existing signal persistence path and schema where possible.
   - If schema changes are required, define their lifecycle and compatibility impact.
   - Preserve timestamps, process identity and evidence linkage.

8. **Connect the signal to patterns and hypotheses**
   - Determine whether the signal participates in existing relationships.
   - Update the diagnostic knowledge catalogue only when there is a justified diagnostic relationship.
   - Avoid adding a knowledge entry simply to make a new signal appear to have a root-cause interpretation.

9. **Expose it to operators**
   - Confirm the signal appears in the appropriate API/dashboard path.
   - Ensure labels and descriptions are understandable.
   - Ensure the UI does not imply stronger certainty than the detector supports.

10. **Test and document**
    - Add unit/component tests and a reproducible host-level test where feasible.
    - Test both capability-present and capability-absent cases.
    - Update the signal reference and relevant user-facing documentation.

### 5.2 Signal workflow diagram

```text
Define signal semantics
         |
         v
Identify required evidence
         |
         v
Check existing provider/capabilities
         |
         +----------------------+
         |                      |
   Existing evidence       New evidence needed
         |                      |
         |                Add/extend BPF
         |                provider and registry
         |                      |
         +----------+-----------+
                    |
                    v
             Implement detector
                    |
                    v
           Add config / thresholds
                    |
                    v
          Persist and correlate
                    |
                    v
       Pattern / knowledge integration
                    |
                    v
          Dashboard / export path
                    |
                    v
             Tests and docs
```

### 5.3 Files and modules to inspect

The exact filenames depend on the signal and current repository layout. At minimum, identify the relevant existing files in these areas:

| Area | Change when |
|---|---|
| BPF source | New kernel evidence must be collected. |
| Provider implementation | A new collection mechanism is required or an existing provider must be extended. |
| Provider registry | A provider is added or its requirements change. |
| Capability manager/resolver | A new capability requirement or provider-selection rule is needed. |
| Signal detector/dispatcher | New detection logic is introduced. |
| Configuration parser and `config.xml` | New tunable parameters are required. |
| Database access/schema | New persisted fields or records are required. |
| Pattern engine/knowledge XML | New signal relationships or hypothesis mappings are justified. |
| Dashboard/API/CSV | The signal or its supporting details must be exposed. |
| Tests/documentation | Behaviour and operator meaning must be verified and explained. |

For the implementation plan, replace these logical touchpoints with the exact source filenames and function names discovered in the final repository.

## 6. Adding an enrichment source

An enrichment source provides contextual information that helps interpret existing evidence, signals, patterns or hypotheses. Unlike a new signal, enrichment does not necessarily represent a new diagnostic condition.

Potential examples of enrichment categories include process metadata, executable identity, deployment context or network endpoint context. These are examples of possible extensions, not a statement that all are part of PDM V1.

### 6.1 Enrichment implementation workflow

1. **Define the context**
   - State what information is being added.
   - Explain which diagnostic question it helps answer.
   - Identify the process, signal, pattern or hypothesis to which it applies.

2. **Identify the source**
   - Determine whether the information comes from the local operating system, a configuration source or an external system.
   - Define access permissions, freshness and failure behaviour.
   - Avoid making an external dependency mandatory for core PDM operation unless explicitly required.

3. **Define the data model**
   - Choose stable field names and types.
   - Include source and observation time where relevant.
   - Define how missing, stale or conflicting values are represented.
   - Avoid storing secrets or unnecessary sensitive data.

4. **Implement collection**
   - Reuse an existing provider/collection pattern if appropriate.
   - Keep collection separate from hypothesis interpretation.
   - Define refresh frequency and caching behaviour.
   - Handle unavailable sources without blocking core diagnostics.

5. **Associate the enrichment**
   - Define the join/association key, such as process identity or evidence reference.
   - Account for process exit and PID reuse.
   - Preserve time context so stale metadata is not attached to a later process that reuses the same PID.

6. **Persist only when needed**
   - Decide whether enrichment must be persisted or can be resolved at presentation/evaluation time.
   - If persisted, define retention and lifecycle.
   - Avoid unnecessary database writes or large payloads.

7. **Make it available to diagnostics**
   - Expose the enrichment to the component that needs it.
   - Keep the distinction between observed facts and diagnostic interpretation.
   - Do not let optional enrichment silently change the meaning of an existing signal.

8. **Expose and validate**
   - Update dashboard/API/export only where it adds operator value.
   - Test missing, stale, malformed and unavailable enrichment.
   - Document source, meaning and limitations.

### 6.2 Enrichment workflow diagram

```text
Define diagnostic context
          |
          v
Identify source and access model
          |
          v
Define enrichment data model
          |
          v
Implement collection / refresh
          |
          v
Associate with process/evidence
          |
          v
Persist if required
          |
          v
Expose to diagnostic consumers
          |
          v
Dashboard / API / export (if useful)
          |
          v
Tests, privacy review and docs
```

### 6.3 Enrichment versus signal

| Question | New signal | Enrichment source |
|---|---|---|
| Does it describe a diagnostic condition? | Yes | Not necessarily |
| Does it require a detector? | Usually | Not necessarily |
| Does it add contextual attributes? | May do so | Yes, that is its primary purpose |
| Does it participate in patterns? | Often | Only if explicitly designed to |
| Can it exist without changing signal semantics? | Usually not applicable | Yes |

## 7. Pattern engine and diagnostic knowledge

### 7.1 Pattern primitives

The PDM V1 pattern model includes:

- Sequence.
- Co-occurrence.
- Co-existence.
- Persistent.
- Repeating.

The pattern engine evaluates temporal relationships among signals. When adding or modifying a pattern, define:

- The participating signal types.
- The required order or overlap.
- The time window.
- Whether repetition or persistence matters.
- How the pattern starts, remains active and ends.
- How duplicate or overlapping observations are handled.
- How the pattern is explained to the operator.

### 7.2 Pattern strength

Pattern strength is an implementation-defined measure of support for a pattern. Do not call it a probability or confidence percentage unless the implementation explicitly defines that interpretation.

When changing pattern-strength logic:

- Preserve deterministic behaviour for equivalent input.
- Document every contributing factor.
- Test boundary conditions and time-window transitions.
- Test missing and delayed signals.
- Ensure the UI can expose the supporting signals and evidence.
- Avoid silently changing the meaning of an existing score.

### 7.3 Diagnostic knowledge catalogue

The V1 catalogue in `pdm_linux_diagnostic_knowledge.xml` is frozen at 15 entries: seven signal meanings and eight two-signal relationships.

A knowledge-catalogue change should be treated as a diagnostic-model change, not merely an XML edit. Review:

- Whether the relationship is technically justified.
- Whether temporal ordering is required.
- Whether the relationship is applicable across the supported kernel/provider variants.
- Whether the wording overstates causality.
- Whether the hypothesis can be traced to its supporting patterns and signals.
- Whether existing diagnostic outcomes change.

## 8. Configuration and persistence

### 8.1 Configuration

`config.xml` contains runtime configuration, including database and signal/detector settings. Tunable thresholds should be configuration-driven where the current architecture expects them.

When adding a configuration field:

- Define its type, units and valid range.
- Provide a safe default.
- Validate parsing and invalid values.
- Document whether a restart is required for changes to take effect.
- Keep secrets out of the configuration file unless the design explicitly requires a protected secret mechanism.

The dashboard listener address and port are build defaults in V1, not settings in `config.xml`.

### 8.2 SQLite

PDM V1 uses embedded SQLite. Known tables include:

- `pdm_events`
- `pdm_signal`
- `pdm_process_resource_snapshot`
- `pdm_monitored_process`
- `pdm_health_snapshot`

Treat this as an internal runtime schema unless a supported external contract is explicitly documented.

The current V1 database initialisation removes the previous transient database before opening/initialising it. Do not design features that assume the database is a durable historical store across restarts. If diagnostic data must survive a restart, define and implement an explicit supported export or retention mechanism.

## 9. Dashboard and API integration

A new signal or enrichment feature may need changes beyond the backend:

- API response structures.
- Dashboard data handling.
- Labels, tooltips and explanatory text.
- Timeline or graph presentation.
- CSV export.
- Documentation and screenshots.

Keep the dashboard as a consumer of diagnostic state. Avoid duplicating detector or pattern logic in JavaScript.

When adding UI output, preserve the diagnostic traceability path:

**Hypothesis → Patterns → Signals → Evidence**

If an item is not available on a host because a provider is unsupported, represent that state accurately rather than displaying it as a confirmed absence of the underlying condition.

## 10. Build and development environment

The PDM development baseline has used Linux with:

- GCC and Clang.
- libbpf and bpftool.
- libelf/elfutils.
- BTF/CO-RE support where available.
- libxml2.
- zlib.
- OpenSSL.
- SQLite embedded in the application.
- CivetWeb for the embedded dashboard.

The exact package names and versions vary by distribution. Use the dependency list and build instructions maintained with the final source repository. Do not copy runtime libraries from one distribution into another to work around ABI incompatibility.

### 10.1 Distribution-specific builds

PDM V1 has separate x86_64 builds for:

- Ubuntu Server 24.04.4 LTS.
- RHEL 8.10.
- RHEL 9.9.

Do not assume one binary is portable across all three. The Ubuntu build uses a newer GLIBC/runtime baseline than RHEL 8.10. Build and validate each target using its intended toolchain/runtime environment.

### 10.2 Build reproducibility

For every release build, record:

- Distribution and exact release.
- Architecture.
- Kernel version on the build host.
- GLIBC version.
- Compiler versions.
- Relevant library versions.
- Build flags and configuration.
- Source revision/commit identifier.
- Build date and package/archive identifier.
- Dynamic dependency output.
- Test results.

The build-specific README should contain the verified build information. Do not publish placeholder or inferred version values as facts.

## 11. Testing strategy

Testing should cover the diagnostic pipeline, not only whether the executable starts.

### 11.1 Detector tests

For each signal, test:

- Expected positive condition.
- Expected negative condition.
- Threshold boundaries.
- Observation-window boundaries.
- Repeated observations.
- State reset/decay.
- Process exit and PID lifecycle.
- Missing or delayed evidence.
- Capability/provider unavailable case.

### 11.2 Provider tests

Test:

- Capability detection.
- Provider registration.
- Resolver selection.
- Successful load/attach on a supported host.
- Expected rejection or fallback when prerequisites are absent.
- Event delivery and decoding.
- Cleanup after normal shutdown.
- Cleanup after partial initialisation failure.

### 11.3 Pattern tests

Test:

- Each supported primitive.
- Correct sequence and ordering.
- Co-occurrence and overlap boundaries.
- Persistence duration.
- Repetition behaviour.
- Duplicate signals.
- Missing signals.
- Delayed signals.
- Pattern termination and reactivation.
- Pattern-strength calculation and its boundaries.

### 11.4 Integration tests

Verify the complete path:

1. Start PDM with the intended build.
2. Confirm capability discovery and provider status.
3. Select a test process.
4. Generate a reproducible workload.
5. Confirm evidence collection.
6. Confirm signal creation.
7. Confirm pattern evaluation.
8. Confirm hypothesis generation where the diagnostic knowledge supports it.
9. Inspect the dashboard path.
10. Verify CSV export and data meaning.
11. Stop PDM and verify clean shutdown.

### 11.5 Cross-distribution tests

Run tests against the exact release target distributions and architectures. At minimum, distinguish:

- Binary/library compatibility.
- Kernel capability/provider availability.
- Signal behaviour.
- Dashboard/TLS behaviour.
- Package layout and runtime write permissions.

A successful `ldd` check does not prove that kernel capabilities are available. A successful startup does not prove that every provider or signal is active.

## 12. Performance and resource discipline

PDM is intended to remain lightweight. The V1 target is:

- Idle CPU usage below 1%.
- Idle memory footprint within approximately 20–25 MB.

Prior baseline observations on the development VM were approximately 0.3–0.5% CPU and 22.4 MB RSS. These are observations from that environment, not universal performance guarantees.

When changing collection or analysis logic:

- Avoid unnecessary high-frequency polling.
- Bound buffers and retained state.
- Avoid repeated database scans where an incremental approach is suitable.
- Keep expensive work out of hot BPF event paths.
- Measure idle and active overhead.
- Test with multiple monitored processes.
- Record workload, kernel, architecture and measurement method.

## 13. Security and safe development

PDM performs kernel-level observation and is run with elevated privileges in the V1 operating model. Treat every code path, package file and runtime configuration as security-relevant.

Development requirements:

- Validate all configuration and externally supplied values.
- Check allocation, parsing and I/O errors.
- Bound event sizes and buffer use.
- Avoid unsafe assumptions about PID/TID lifetime.
- Ensure BPF maps and programs are cleaned up.
- Ensure partial initialisation failures do not leave resources attached.
- Protect authentication and TLS material.
- Keep the dashboard loopback-bound in V1.
- Do not add remote exposure without a separate access-control and security review.
- Do not weaken file permissions or installation-tree protections.

The installation tree must be writable only by the designated installation administrator or another explicitly trusted privileged account. The key security property is that untrusted users must not be able to modify files later executed with elevated privileges. This does not require a universal `root:root` ownership model.

### 13.1 Static analysis and security review

The V1 security review used developer-level static and source assessment, including Cppcheck and compiler diagnostics. This is not an independent third-party security certification or penetration test.

When changing security-sensitive code, rerun the relevant static analysis and regression checks, review findings, and document any accepted limitations.

## 14. Debugging guidance

When diagnosing a development or integration failure, collect enough context to distinguish an ABI issue, a kernel capability issue, a provider issue and a detector issue.

Useful host information:

```bash
cat /etc/os-release
uname -a
uname -m
ldd --version | head -1
ldd ./bin/pdm_sdk
test -r /sys/kernel/btf/vmlinux && echo "BTF available" || echo "BTF not available"
```

Also capture:

- Complete PDM startup output.
- Source revision and build identifier.
- Active capability/provider status.
- Relevant configuration values, with secrets redacted.
- The selected PID and workload reproduction steps.
- Relevant event/signal/pattern records.
- The time window of the observed behaviour.

Do not share dashboard credentials, private keys, tokens or sensitive application data in issue reports.

## 15. Release and contribution checklist

Before a change is considered complete:

- [ ] Diagnostic semantics are documented.
- [ ] Provider/capability prerequisites are defined.
- [ ] Error and cleanup paths are handled.
- [ ] Configuration defaults and validation are present where needed.
- [ ] Persistence changes are reviewed.
- [ ] Pattern and diagnostic-knowledge effects are understood.
- [ ] Dashboard/API/export behaviour is verified where applicable.
- [ ] Tests cover positive, negative and unavailable-capability cases.
- [ ] Performance impact is measured.
- [ ] Security implications are reviewed.
- [ ] User Guide and Architecture Guide are updated where needed.
- [ ] Build-specific compatibility is validated.
- [ ] Release notes and source revision are recorded.

## 16. Possible areas for PDM expansion

The following are potential extension areas, not commitments or claims of existing V1 functionality.

### 16.1 Additional diagnostic signals

Additional signals can expand the range of runtime conditions PDM can recognise. Candidates should be selected based on:

- A clearly defined operational problem.
- Evidence that can be collected reliably.
- A meaningful distinction from existing signals.
- A testable detector definition.
- A useful relationship to existing patterns and hypotheses.
- A measurable resource and performance cost.

### 16.2 Additional enrichment sources

Enrichment can make an existing diagnostic lead more useful without creating another signal. Potential categories include:

- Process executable and command metadata.
- Service or workload identity.
- Container or namespace context.
- Network endpoint metadata, such as source/destination address and port, where collection and privacy constraints permit.
- Deployment/change context supplied by an external system.

For each enrichment source, define provenance, freshness, association semantics, failure behaviour and data sensitivity. Do not allow optional enrichment to become a hidden hard dependency for core PDM operation.

### 16.3 Cross-process and cross-host relationships

PDM V1 focuses on selected processes within a Linux environment. A future diagnostic layer could correlate process-level evidence with additional context across processes or hosts. Such a feature would require explicit identity, time alignment, transport, retention and trust models. It should not be implemented by overloading the V1 single-host pattern model without an architectural review.

### 16.4 OpenTelemetry integration

Signal export to OpenTelemetry is a potential integration path in the PDM roadmap. When implementing or extending export, preserve PDM's diagnostic semantics and distinguish raw measurements, signals, patterns and hypotheses. Do not flatten all four into indistinguishable metric values.

## 17. Glossary

| Term | Meaning |
|---|---|
| Evidence | An observed event, state or resource condition. |
| Provider | A component that collects a class of evidence. |
| Capability | A host/kernel feature required by a provider. |
| Signal | A diagnostic condition derived from evidence. |
| Pattern | A temporal or relational structure among signals. |
| Hypothesis | A diagnostic interpretation supported by patterns and signals. |
| Enrichment | Contextual information that helps interpret existing diagnostics. |
| Diagnostic knowledge | Structured signal meanings and relationships used by hypothesis evaluation. |
| CO-RE | Compile Once – Run Everywhere, used with BTF-aware eBPF portability mechanisms. |
| BTF | BPF Type Format metadata used by relevant eBPF tooling and attachment approaches. |

---

**End of PDM V1 Developer Guide draft.**
