# Process Dependency Model (PDM)

### From signals towards causality.

PDM is a lightweight Linux process diagnostics SDK that uses eBPF to collect kernel-level evidence, identify diagnostic signals, correlate patterns over time, and generate diagnostic hypotheses.

It helps engineers investigate why a Linux process is experiencing performance degradation by examining the underlying system and process behaviour.

Rather than presenting another collection of metrics, PDM attempts to interpret system behaviour and provide diagnostic leads that help narrow down the investigation.

## Why PDM?

Application performance is influenced by more than application code.

A process may experience delays because of CPU contention, memory behaviour, thread synchronisation, I/O activity, or network dependencies. These conditions can affect application performance even when the application itself has no obvious internal fault.

Traditional monitoring tools are valuable for collecting and visualising metrics. PDM focuses on interpreting lower-level process and kernel evidence to help identify possible sources of performance degradation.

## How it works

PDM follows a diagnostic pipeline:

**Evidence → Signals → Patterns → Interpretation**

- **Evidence:** Collects process and kernel-level information using eBPF and other lightweight system observations.
- **Signals:** Identifies relevant behavioural conditions from the collected evidence.
- **Patterns:** Correlates signals temporally to identify relationships and recurring behaviour.
- **Interpretation:** Presents diagnostic interpretation with associated strength or confidence to guide further investigation.

PDM is designed to assist troubleshooting. Its hypotheses are diagnostic leads, not guaranteed root-cause determinations.

## V1 diagnostic capabilities

PDM V1 includes detectors for:

| Signal | Diagnostic area |
|---|---|
| MEMORY_GROWTH | Process memory behaviour |
| THREAD_GROWTH | Thread creation and growth |
| FUTEX_BLOCK | Thread synchronisation and blocking |
| CPU_SATURATION | CPU resource saturation |
| CPU_STARVATION | CPU scheduling and availability |
| IO_STALL | I/O-related waiting |
| NETWORK_WAIT | Network-related waiting |

The Pattern Engine correlates signals using temporal relationships such as sequences, co-occurrence, co-existence, persistence, and repetition.

## Architecture

PDM uses a capability-driven architecture. It discovers available kernel capabilities at runtime and resolves suitable evidence providers instead of relying solely on kernel version checks.

![PDM SDK Architecture](docs/images/PDM_Architecture.jpeg)

## Intended users

PDM is intended for:

- Site Reliability Engineers (SREs)
- DevOps and Linux operations teams
- Developers investigating Linux process performance
- Small and medium-sized enterprises seeking self-hosted diagnostic capabilities

PDM is particularly relevant where teams prefer to retain diagnostic data and tooling within their own infrastructure rather than depend entirely on SaaS-based observability platforms.

## Platform support

PDM V1 provides separately built and tested archives for:

| Distribution | Version | Architecture |
|---|---|---|
| Ubuntu Server | 24.04.4 LTS and above | x86_64 |
| Red Hat Enterprise Linux | 8.10 | x86_64 |
| Red Hat Enterprise Linux | 9.9 and above| x86_64 |

Red Hat Enterprise Linux 9.9 is compatible with Oracle Linux 9.7 and above, SLES 15 SP7 and above.
Use the build corresponding to your Linux distribution. Compiled binaries are not interchangeable across these environments.

## Documentation

The `docs/` directory contains:

- **User Guide:** Installation, operation, and dashboard usage.
- **Architecture Guide:** PDM architecture and internal design.
- **Developer Guide:** Development structure and guidance for extending PDM.

## Release downloads

PDM V1 release archives, SHA-256 checksums, and Code Security Review reports will be published under [GitHub Releases](../../releases).

Each platform release contains a self-contained archive with the corresponding build and its deployment documentation.

## Runtime and security

- PDM requires elevated privileges to access the required kernel/eBPF functionality.
- The embedded dashboard uses HTTPS.
- The dashboard binds to `127.0.0.1` on port `3737` by default.
- Dashboard authentication uses a single credential.
- Remote dashboard access can be established through SSH tunnelling.
- PDM does not expose its dashboard directly on an external network interface by default.

Refer to the User Guide for deployment and access instructions.

## Project status

PDM V1 is the initial public release of the Process Dependency Model.

The project is open source. Contributions, technical feedback, and suggestions are welcome.

## License

See the repository's `LICENSE` file for licensing terms.
