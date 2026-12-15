# PDM V1 â€” Architecture Guide

**Process Dependency Model**  
**Tagline:** From signals towards causality.

> **Document status:** Architecture Guide draft for PDM V1. This document describes the V1 architecture and design intent based on the current product baseline. Confirm implementation-specific names, interfaces, configuration keys and diagrams against the final release source before publication.

---

## 1. Purpose and scope

PDM (Process Dependency Model) is a lightweight Linux process-diagnostics system. It collects selected runtime evidence from the Linux kernel and process environment, derives diagnostic signals, correlates those signals into patterns, and presents hypotheses that can help an operator investigate application performance problems.

PDM is designed to help answer a practical operational question:

> What observable runtime conditions may explain why this process is behaving poorly?

PDM is not intended to be another general-purpose metrics dashboard. Its purpose is to turn selected low-level observations into structured diagnostic leads while retaining a traceable path back to the supporting evidence.

This guide explains:

- The diagnostic model and the relationship between its stages.
- The major architectural components and their responsibilities.
- How kernel capabilities influence evidence-provider selection.
- How evidence becomes signals, patterns and hypotheses.
- How diagnostic data is stored and presented.
- The design decisions and V1 boundaries that shape the system.

This is an architecture-level description. Installation and day-to-day operation are covered by the PDM V1 User Guide. Source-level contribution and extension workflows belong in the Developer Guide.

## 2. Architectural principles

### 2.1 From observation to explanation

PDM separates raw observations from diagnostic interpretation. Evidence is collected first; signals describe meaningful conditions; patterns capture relationships between signals; hypotheses express a diagnostic interpretation.

This separation helps prevent a single metric or event from being treated as a root-cause conclusion.

### 2.2 Evidence-backed diagnostics

A diagnostic hypothesis should be traceable through the patterns and signals that support it, down to the collected evidence where that evidence is available. The operator should be able to inspect the basis for a diagnostic lead rather than relying on an unexplained score or label.

### 2.3 Capability-driven portability

Linux distributions and kernel builds differ in the tracing mechanisms and BPF features they expose. PDM therefore discovers relevant host capabilities and resolves compatible evidence providers at runtime. Provider selection is based on detected capabilities, not solely on a kernel-version comparison.

### 2.4 Lightweight, local deployment

PDM V1 is distributed as a portable folder in a `.tar.gz` archive. It uses an embedded SQLite database and an embedded web dashboard. It does not require a central control plane or a system-wide package installation.

### 2.5 Diagnostic assistance, not automatic remediation

PDM presents diagnostic hypotheses for operator investigation. It does not automatically restart, reconfigure, tune or remediate applications. A hypothesis is a lead to validate using application logs, metrics, traces, deployment history and other operational evidence.

## 3. High-level architecture

The central diagnostic flow is:

**Evidence â†’ Signals â†’ Patterns â†’ Hypotheses**

At a high level, PDM contains the following functional areas:

1. **Kernel evidence providers** â€” collect selected evidence using available Linux kernel tracing and BPF mechanisms.
2. **Capability management and provider resolution** â€” discover host capabilities and select compatible providers.
3. **Signal detection** â€” interpret evidence and resource observations as diagnostic signals.
4. **Pattern engine** â€” identify temporal and relational structures across signals.
5. **Diagnostic knowledge and hypothesis layer** â€” use defined diagnostic meanings and relationships to produce hypotheses.
6. **Persistence** â€” store runtime diagnostic information in a local SQLite database.
7. **Dashboard and export** â€” allow an operator to inspect status, monitored processes, diagnostic timelines and exported data.

### PDM SDK architecture diagram

The following diagram presents the PDM V1 components and their relationships, including the user interface, core processing pipeline, storage layer, evidence providers and Linux kernel interfaces. Planned and future components are labelled as such in the diagram.

![PDM SDK Architecture (V1)](images/PDM_Architecture.jpeg)

*Figure 1. PDM SDK Architecture (V1).*

### 3.1 Logical flow

```text
                Linux host
                    |
        +-----------v------------+
        | Capability Management  |
        | Discover host features |
        +-----------+------------+
                    |
        +-----------v------------+
        | Provider Resolver      |
        | Select compatible      |
        | evidence providers     |
        +-----------+------------+
                    |
        +-----------v------------+
        | Evidence Providers     |
        | eBPF / kernel hooks    |
        | process observations   |
        +-----------+------------+
                    |
                    v
              [ Evidence ]
                    |
                    v
             [ Signal Engine ]
                    |
                    v
                [ Signals ]
                    |
                    v
              [ Pattern Engine ]
                    |
                    v
                [ Patterns ]
                    |
                    v
        [ Diagnostic Knowledge / ]
        [ Hypothesis Evaluation   ]
                    |
                    v
              [ Hypotheses ]
                    |
          +---------+----------+
          |                    |
          v                    v
      [ SQLite ]         [ Dashboard ]
                               |
                         [ CSV Export ]
```

The diagram is a logical view, not a process/thread diagram. Exact runtime sequencing and internal function boundaries should be checked against the release source.

## 4. Capability management and provider resolution

### 4.1 Why capability discovery is needed

PDM uses Linux kernel facilities to observe process and system behaviour. The availability of a particular tracing mechanism can vary with:

- Kernel configuration and version.
- Distribution-specific kernel patches and backports.
- BTF availability.
- Available tracepoints, kprobes or other attachment mechanisms.
- Permissions and host security policy.

A provider that is usable on one host may not be usable on another, even when both hosts report similar kernel versions.

### 4.2 Capability-driven design

PDM separates capability discovery from provider selection:

- **Capability management** determines which relevant host features are available.
- **Provider registry** describes the evidence providers known to PDM.
- **Provider resolver** evaluates the detected capabilities and selects providers that can operate on the host.

This design avoids making kernel-version checks the sole source of truth. A kernel version may be useful context, but runtime capability checks determine whether a required mechanism is actually available.

### 4.3 Provider selection and signal availability

A signal may depend on one or more evidence sources. If a required provider cannot be selected, the corresponding evidence may not be collected and the signal may not be available.

Operators should therefore review the capability and provider status before interpreting the absence of a signal. An empty diagnostic timeline does not, by itself, prove that the monitored process has no performance issue.

### 4.4 Kernel compatibility example

The PDM V1 qualification work identified an important difference between enterprise Linux kernel families:

- RHEL 8.10 uses a 4.18-series kernel and does not provide `tp_btf` support in the qualified environment.
- RHEL 9 uses the 5.14 kernel family and supports `tp_btf` in the qualified environment.

PDM's provider-resolution approach is intended to select compatible alternatives where those alternatives are implemented. This does not mean every signal is guaranteed to be available on every host. The active provider set must be checked at runtime.

## 5. Evidence collection

Evidence is the lowest-level diagnostic input in the PDM model. It represents an observed event, state or resource condition that can be used by a detector.

PDM uses eBPF and Linux kernel tracing facilities where supported. The implementation uses libbpf and CO-RE/BTF-related mechanisms where available. The provider layer isolates the signal logic from the details of the particular kernel attachment mechanism.

### 5.1 Monitored-process model

PDM V1 follows an operator-selected process model:

1. The operator identifies a process by PID in the dashboard.
2. PDM adds the process to its monitored-process set.
3. Evidence collection and signal evaluation operate in the context of selected processes, subject to the relevant provider's implementation and kernel capabilities.
4. The operator can review diagnostic output associated with the monitored process.

The V1 workflow adds processes individually. Process identity and visibility can be affected by namespaces, containers and the permissions of the environment in which PDM is running. Validate PID selection in the target deployment environment.

### 5.2 Evidence providers

Evidence providers encapsulate the collection mechanism needed to obtain a particular class of evidence. A provider may use an eBPF program attached through a supported hook or another supported observation path.

The provider resolver selects from the registered providers based on the host's detected capabilities. This allows PDM to support different kernel environments without treating one kernel attachment method as universally available.

### 5.3 Evidence versus metrics

A metric is commonly a measurement over time, such as CPU utilisation or memory consumption. PDM can use resource observations, but its diagnostic model is broader: it collects evidence that can be interpreted by detectors and correlated with other signals.

Evidence should not be confused with a conclusion. A blocked thread observation, for example, is supporting evidence; it does not alone establish why the thread was blocked or whether that condition caused the application-level symptom.

## 6. Signal model

A signal is a meaningful diagnostic observation derived from evidence or resource observations. Signals provide a consistent vocabulary for describing runtime conditions.

The signal layer separates collection mechanics from diagnostic meaning. A detector consumes the evidence it needs and determines whether a defined condition has been observed.

### 6.1 V1 signal catalogue

The following signal families are part of the PDM V1 baseline:

| Signal | Diagnostic meaning at a high level |
|---|---|
| `MEMORY_GROWTH` | A process exhibits a growing memory-use pattern. |
| `THREAD_GROWTH` | A process exhibits a growing thread-count pattern. |
| `FUTEX_BLOCK` | Evidence indicates futex-related thread blocking. |
| `CPU_SATURATION` | CPU resource observations indicate saturation. |
| `CPU_STARVATION` | CPU scheduling delay may be affecting the selected process. |
| `IO_STALL` | Evidence indicates process-related I/O waiting or stalls. |
| `NETWORK_WAIT` | Evidence indicates network-related waiting. |

These descriptions are intentionally high-level. Exact detector thresholds, sampling windows, event fields and availability conditions are implementation- and configuration-dependent. Refer to the release configuration and User Guide for operator-facing details.

### 6.2 Signal lifecycle

A signal lifecycle can be understood as:

1. **Evidence availability** â€” the required provider and observations are available.
2. **Detection** â€” the detector evaluates the evidence or resource observations.
3. **Signal creation/update** â€” the diagnostic condition is represented in the signal model.
4. **Persistence** â€” signal information is stored where required for subsequent processing and presentation.
5. **Correlation** â€” the pattern engine evaluates signal relationships over time.

Not every signal necessarily uses identical collection or evaluation mechanics. The lifecycle is a conceptual description of the separation of responsibilities.

### 6.3 Signal semantics and thresholds

Thresholds and detector parameters influence when a signal is emitted or updated. PDM V1 moved threshold configuration out of hard-coded C logic and into configuration. The effective values in the shipped `config.xml` are authoritative for a particular release build.

Do not infer exact thresholds from the high-level signal names. When documenting or changing a detector, describe its observation window, threshold semantics, reset/decay behaviour and any capability dependency.

## 7. Pattern engine

A pattern represents a relationship among signals. The pattern engine evaluates signals over time to identify structures that may be diagnostically meaningful.

The engine is designed to consider temporal relationships rather than treating every signal as an isolated event. It runs as a separate processing thread and periodically evaluates persisted diagnostic information.

### 7.1 Pattern primitives

The PDM V1 pattern model includes the following conceptual primitives:

| Primitive | Meaning |
|---|---|
| Sequence | Signals occur in a defined order, such as A â†’ B â†’ C. |
| Co-occurrence | Signals are observed together within a relevant time context. |
| Co-existence | Signals remain present during overlapping periods. |
| Persistent | A signal or relationship continues over a period of time. |
| Repeating | A signal or relationship recurs over time. |

The actual matching windows, conditions and pattern-strength calculation are defined by the implementation and diagnostic knowledge/configuration. This table describes the pattern concepts, not a complete formal specification of every rule.

### 7.2 Temporal correlation

Temporal context matters because the order and overlap of conditions can change their diagnostic significance.

For example, a CPU-related signal followed by a blocking-related signal may provide a different diagnostic lead from the same signals observed independently or in the reverse order. PDM's pattern engine provides the mechanism to represent and evaluate such relationships.

A pattern is still not a root-cause conclusion. It is an intermediate diagnostic structure that contributes to hypothesis evaluation.

### 7.3 Pattern strength

PDM presents pattern strength as an indication of how strongly the observed pattern is supported according to the implemented pattern logic. It should not be described as a statistical probability or a calibrated likelihood unless the implementation explicitly defines and validates it that way.

For an auditable explanation, the UI and documentation should make it possible to inspect the contributing signals and supporting evidence behind a pattern-strength value.

## 8. Diagnostic knowledge and hypotheses

### 8.1 Diagnostic knowledge catalogue

PDM V1 includes a Linux diagnostic knowledge catalogue in `pdm_linux_diagnostic_knowledge.xml`. The V1 knowledge baseline is frozen and contains 15 entries:

- Seven signal-meaning entries.
- Eight two-signal relationship entries.

The catalogue provides structured diagnostic knowledge used by the hypothesis layer. It is not a general-purpose machine-learning model and should not be presented as one.

### 8.2 Hypotheses

A hypothesis is a diagnostic interpretation produced from relevant patterns and their supporting signals. It is intended to help an operator decide what to investigate next.

A hypothesis should be read as:

- A reasoned diagnostic lead based on the observations available to PDM.
- An interpretation that can be inspected through its contributing patterns and signals.
- A prompt for validation using independent application and infrastructure evidence.

It should not be read as a guaranteed root cause, proof of causality, or an automatic remediation recommendation.

### 8.3 Traceability

The intended diagnostic navigation path is:

**Hypothesis â†’ Patterns â†’ Signals â†’ Evidence**

This traceability is central to PDM's approach. The hypothesis provides the high-level diagnostic lead; patterns show the relationships considered; signals describe the observed conditions; evidence provides the underlying observations where retained and exposed.

## 9. Persistence and data lifecycle

PDM V1 uses SQLite as its embedded local database. This avoids requiring a separate database server for the V1 deployment model.

The current data model includes tables for:

- `pdm_events`
- `pdm_signal`
- `pdm_process_resource_snapshot`
- `pdm_monitored_process`
- `pdm_health_snapshot`

These tables support the runtime event, signal, resource, monitored-process and health information used by PDM. This list is an architectural inventory, not a stable public database API. External applications should not depend on internal schema details unless a future release explicitly documents them as supported interfaces.

### 9.1 Runtime data

The package includes a `data/` directory for runtime database files. Keep the package structure intact and ensure that the account running PDM can write to the required runtime locations.

### 9.2 Database lifecycle limitation

The current V1 database initialisation removes the previous transient database before opening or initialising it. The database should therefore not be treated as durable historical storage across restarts.

Export or preserve diagnostic output required for an incident record before restarting or removing the PDM runtime directory. The dashboard's supported export functionality should be used for operator-facing evidence retention.

## 10. Dashboard and interaction layer

PDM V1 includes an embedded web dashboard served by CivetWeb. The dashboard provides the operator interface for host/SDK status, process selection and diagnostic review.

### 10.1 Main responsibilities

The dashboard allows an operator to:

- Review SDK and host health.
- Inspect detected capabilities and active evidence providers.
- Browse processes and select a PID for monitoring.
- Review signals, patterns and hypothesis timelines.
- Inspect diagnostic relationships and supporting information exposed by the build.
- Export available hypothesis timeline data as CSV.

The dashboard is an interaction and presentation layer. It does not replace the underlying evidence, signal and pattern processing.

### 10.2 Listener and access model

PDM V1 serves the dashboard over HTTPS and binds the listener to loopback by default:

- Address: `127.0.0.1`
- Port: `3737`
- URL on the PDM host: `https://127.0.0.1:3737/`

The listener defaults are build settings and are not configured through `config.xml`. Remote administration is performed through an SSH tunnel while retaining the loopback-only listener. Direct network exposure and non-loopback access are outside the V1 deployment model.

### 10.3 Authentication and TLS

The V1 dashboard uses single-credential authentication configured at build time. The credential is not stored in `config.xml`. HTTPS is provided by the embedded web server using certificate material stored under the runtime `cert/` directory.

PDM can generate a self-signed certificate when valid certificate material is not already present. A customer-provided CA-signed certificate can be used in place of the generated certificate. Protect the private key and the build-specific dashboard credential as sensitive operational material.

For exact session, lockout and certificate behaviour, consult the build-specific User Guide and verify the behaviour against the release executable.

## 11. Packaging and deployment architecture

PDM V1 is delivered as a self-contained folder in a `.tar.gz` archive. It does not install a systemd service or place application files into system-wide locations.

A typical package contains:

```text
pdm_release/
â”œâ”€â”€ bin/
â”‚   â””â”€â”€ pdm_sdk
â”œâ”€â”€ config.xml
â”œâ”€â”€ pdm_linux_diagnostic_knowledge.xml
â”œâ”€â”€ start-pdm.sh
â”œâ”€â”€ README.md
â”œâ”€â”€ LICENSE
â”œâ”€â”€ Licenses/
â”œâ”€â”€ data/
â””â”€â”€ web/
    â””â”€â”€ assets/
```

The exact contents may vary slightly by build. Keep the package-relative layout intact because the launcher and application expect configuration, diagnostic knowledge and dashboard assets at their expected locations.

### 11.1 Distribution-specific builds

PDM V1 provides separate builds for the qualified target distributions:

- Ubuntu Server 24.04.4 LTS.
- Red Hat Enterprise Linux 8.10.
- Red Hat Enterprise Linux 9.9.

The executables are not interchangeable. Runtime ABI and shared-library versions differ across these environments. Use the build-specific README and archive for the target distribution, and validate dynamic dependencies on the deployment host.

## 12. Security architecture and operational boundaries

PDM uses eBPF and performs kernel-level observation. The V1 operating procedure therefore runs PDM with elevated privileges using `sudo`.

The package and its configuration must be treated as privileged software:

- The installation tree must be writable only by the designated installation administrator or another explicitly trusted privileged account.
- Do not allow untrusted users to modify files that may later be executed with elevated privileges.
- Protect the dashboard credential and TLS private key.
- Keep the dashboard listener bound to loopback.
- Use SSH tunnelling for remote operator access.
- Follow the organisation's approval and change-management requirements for kernel-level diagnostics.

This is deployment hardening guidance. It does not prescribe a universal `root:root` ownership model; production ownership and execution identity may vary by deployment.

## 13. Design decisions and rationale

| Design decision | Rationale |
|---|---|
| Evidence â†’ Signals â†’ Patterns â†’ Hypotheses | Separates observation from interpretation and makes diagnostic reasoning inspectable. |
| Capability-driven provider resolution | Accommodates differences in kernel features and tracing mechanisms. |
| Operator-selected PID monitoring | Keeps the V1 monitoring scope explicit and manageable. |
| Separate pattern-processing thread | Allows temporal correlation to be evaluated independently of evidence collection. |
| Embedded SQLite | Keeps V1 deployment lightweight and self-contained. |
| Embedded dashboard | Provides an operator interface without requiring a separate web tier. |
| Loopback-only dashboard | Limits network exposure in V1; remote access uses SSH tunnelling. |
| Portable archive packaging | Avoids distribution package-manager integration in the initial release. |

## 14. V1 boundaries and known limitations

PDM V1 is intentionally bounded:

- It does not provide a central fleet-management control plane.
- It does not claim complete cloud-native or orchestration-level diagnostics.
- Container PID visibility and permissions must be validated in the deployment environment.
- Signal and provider availability depend on host capabilities and security policy.
- The SQLite runtime database is transient across initialisation/restart as described above.
- The dashboard is loopback-only; non-loopback access is deferred.
- Hypotheses are diagnostic leads and require operator validation.
- PDM does not perform automatic remediation.

These boundaries should be considered when evaluating PDM for a production environment.

## 15. Extending the architecture

Two common extension paths are:

### Add a new signal

A new signal introduces a new diagnostic observation or condition. It may require new evidence, a provider change, detector logic, configuration, persistence, pattern relationships, hypothesis knowledge, dashboard handling and tests.

### Add an enrichment source

An enrichment source adds contextual information that helps interpret existing evidence or hypotheses. It may not introduce a new diagnostic condition. Examples of potential enrichment categories include process metadata, deployment context or network endpoint context. These are extension examples, not claims that each source is implemented in V1.

The Developer Guide describes the extension workflows. Exact source-file touchpoints must be validated against the final source tree before implementation.

## 16. Glossary

| Term | Meaning in PDM |
|---|---|
| Evidence | An observed event, state or resource condition used for diagnosis. |
| Provider | A component that collects a class of evidence using an available host mechanism. |
| Capability | A kernel or host feature that determines whether a provider can operate. |
| Signal | A meaningful diagnostic observation derived from evidence. |
| Pattern | A temporal or relational structure among signals. |
| Hypothesis | A diagnostic interpretation based on patterns and supporting signals. |
| Diagnostic knowledge | Structured meanings and relationships used by the hypothesis layer. |
| Pattern strength | An implementation-defined indication of support for a pattern; not inherently a probability. |
| Monitored process | A process selected by the operator for PDM monitoring. |

---

**End of PDM V1 Architecture Guide draft.**


