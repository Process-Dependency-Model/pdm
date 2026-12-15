# PDM V1 — SRE Installation and Operations Guide (RHEL 8.10)

## 1. Overview

**PDM (Process Dependency Model)** is a lightweight Linux diagnostic and
root-cause analysis (RCA) tool. It uses eBPF-based evidence collection
and process/resource observations to identify patterns that may explain
application performance problems.

PDM organises its analysis as:

**Evidence → Signals → Patterns → Hypotheses**

It is intended to help an SRE move from "the application is slow"
towards evidence-backed diagnostic leads for a selected Linux process.

### What PDM does

-   Discovers available kernel capabilities and selects compatible
    evidence providers.
-   Monitors processes selected by the operator.
-   Collects supported evidence and derives signals such as memory
    growth, thread growth, futex blocking, CPU saturation/starvation,
    I/O stall and network wait.
-   Correlates signals over time to identify patterns.
-   Presents diagnostic hypotheses through its embedded web dashboard.
-   Stores runtime diagnostic data in a local SQLite database.

The signals and providers available on a host depend on its kernel
capabilities and the hooks/features available on that system. A signal
being listed in this guide does not mean it will be available on every
Linux distribution or kernel.

### What PDM does not do

-   It does not automatically remediate, restart, reconfigure or tune
    applications.
-   It does not guarantee a definitive root cause. A hypothesis is a
    diagnostic lead that an SRE must validate against application
    behaviour, logs, traces and other operational evidence.
-   It is not a replacement for a metrics platform, logging system,
    distributed tracing platform, APM suite or incident-management
    process.
-   It does not guarantee visibility into every kernel, application or
    workload.
-   It does not provide a cloud control plane or central
    fleet-management service.
-   It does not claim complete cloud-native/container orchestration
    diagnostics. For the V1 deployment model, run PDM in the relevant
    Linux environment and validate process visibility and permissions
    for that environment.

PDM is an observability and diagnostic aid. The operator remains
responsible for interpreting findings and deciding what action to take.

## Build-specific notes — Red Hat Enterprise Linux 8.10

This README applies to the PDM V1 x86_64 build prepared specifically for
**Red Hat Enterprise Linux 8.10**. It is a separate build from the Ubuntu
package; do not substitute the Ubuntu executable.

| Item | RHEL 8.10 qualification baseline |
|---|---|
| Target distribution | Red Hat Enterprise Linux 8.10 (Ootpa) |
| Architecture | x86_64 |
| Kernel recorded during qualification | `4.18.0-553.el8_10.x86_64` |
| GLIBC | `2.28` |
| GCC installed in qualification environment | `8.5.0` |
| Clang installed in qualification environment | `17.0.6` |
| libbpf | `0.5.0` (SONAME `libbpf.so.0`) |
| OpenSSL | `1.1.1k` |
| libxml2 | `2.9.7` |
| elfutils-libelf | `0.190` |
| zlib | `1.2.11` |
| Kernel BTF | Available (`/sys/kernel/btf/vmlinux`) |
| BPF filesystem | Mounted at `/sys/fs/bpf` |

The GCC and Clang versions above identify the toolchain packages present
in the qualification environment; they are not asserted to be the
compilers used to produce the released executable.

### Runtime library and ABI verification

The released `bin/pdm_sdk` executable was inspected on the RHEL 8.10
qualification host. Its dynamic dependencies resolved successfully.
The executable links against the following libraries:

| Library | Resolved SONAME / library |
|---|---|
| libbpf | `libbpf.so.0` |
| libelf | `libelf.so.1` |
| zlib | `libz.so.1` |
| libxml2 | `libxml2.so.2` |
| OpenSSL | `libssl.so.1.1`, `libcrypto.so.1.1` |
| GLIBC | `libc.so.6` |
| Additional transitive dependencies | `libzstd.so.1`, `liblzma.so.5`, `libbz2.so.1`, `libdl.so.2`, `libpthread.so.0`, `libm.so.6` |

The highest GLIBC symbol version required by the executable is
`GLIBC_2.28`. This matches the GLIBC 2.28 runtime on the qualification
host. The `ldd` check confirmed that no shared-library dependencies were
reported as `not found` in that environment.

These observations describe the tested RHEL 8.10 environment. Confirm
runtime library availability on the actual deployment host because
package updates and repository configuration can change installed
versions.

**Do not use the Ubuntu build on RHEL 8.10.** The Ubuntu executable was
observed to require newer GLIBC symbol versions (`GLIBC_2.33`,
`GLIBC_2.34` and `GLIBC_2.38`), `libbpf.so.1` and OpenSSL 3 libraries.
The qualified RHEL 8.10 environment provides GLIBC 2.28,
`libbpf.so.0` and OpenSSL 1.1.1. Use only the RHEL 8.10-specific PDM
archive.

### Kernel/provider compatibility

The qualification host reported kernel BTF information as available and
had the BPF filesystem mounted at `/sys/fs/bpf`. However, the RHEL 8.10
4.18-series kernel does not support `tp_btf` attachments. BTF
availability must not be interpreted as support for every BPF attachment
mechanism.

PDM's capability-driven provider resolution selects compatible
alternatives where implemented. Provider and signal availability can
therefore differ from the Ubuntu and RHEL 9.9 builds. Check the
capability/provider status on the target host rather than assuming every
signal is active.

### Release archive verification

| Item | Value |
|---|---|
| Archive | `pdm-v1-rhel-8.10-x86_64.tar.gz` |
| Recorded archive size | 1.9 MB |
| SHA-256 | `553a37e993c8a8e04e5c0dc60074148a88c1d8a320eba924f78050805b663313` |

Verify the archive after transfer and before extraction:

```bash
sha256sum pdm-v1-rhel-8.10-x86_64.tar.gz
```

## 2. Package contents

The V1 distribution is a self-contained folder delivered as a `.tar.gz`
archive. It does not install files into system-wide locations and does
not require a systemd service.

A typical extracted directory looks like this:

``` text
pdm_release/
├── bin/
│   └── pdm_sdk
├── config.xml
├── pdm_linux_diagnostic_knowledge.xml
├── start-pdm.sh
├── README.md
├── Licenses/
├── data/                         # Runtime database directory
└── web/
    └── assets/
        ├── dashboard.css
        ├── dashboard.js
        ├── index.html
        └── pdm-logo.png
```

The `data/` directory is used for the local runtime database. The
`cert/` directory and `cert/server.pem` are created by PDM at runtime
when valid certificate material is not already present. Neither
generated certificate material nor a private key should be shipped in
the release archive.

Keep the directory structure intact. The launcher sets the PDM directory
as the working directory so that configuration, diagnostic knowledge and
dashboard assets can be found using their package-relative paths.

## 3. Host prerequisites and compatibility

PDM is a Linux application that uses eBPF. The executable and its
runtime libraries must be compatible with the target distribution.

Before deploying to a production or test host, check:

-   Linux architecture matches the supplied executable (the current
    package under test is x86_64).
-   The host provides compatible runtime libraries, including libbpf,
    libxml2 and OpenSSL, plus their dependencies.
-   The kernel exposes the BPF features and tracing hooks required by
    the providers.
-   BTF, tracepoints, kprobes or other capabilities required by
    particular providers are available and accessible.
-   The host security policy permits the required eBPF operations.

The RHEL 8.10 V1 build is qualified for RHEL 8.10 x86_64. The
recorded qualification host used kernel
`4.18.0-553.el8_10.x86_64` and GLIBC `2.28`. This is a separate
distribution-specific executable. Do not use the Ubuntu or RHEL 9
executable on RHEL 8.10. Check `ldd ./bin/pdm_sdk` on the target host and
confirm that no shared libraries are reported as `not found`.

Useful pre-flight checks (run on the target host):

``` bash
uname -m
uname -r
cat /etc/os-release
ldd --version | head -1
ldd ./bin/pdm_sdk
test -r /sys/kernel/btf/vmlinux && echo "BTF available" || echo "BTF not available"
```

If `ldd` reports a missing library or a missing symbol version, resolve
the compatibility issue using a supported build/package for that
distribution. Do not copy arbitrary system libraries from another
distribution into the PDM folder.

**Distribution qualification status:** this README applies only to the
build identified above. Compatibility must still be recorded separately
for each tested release, architecture and kernel. Do not treat an
untested combination as certified.

## 4. Copy and install

PDM is portable and folder-based. There is no conventional system-wide
installation step.

### 4.1 Copy the archive to the Linux host

Copy the release archive to the target host using your approved transfer
method. For example, from an administrator workstation:

``` bash
scp -P <ssh-port> pdm-v1-rhel-8.10-x86_64.tar.gz <user>@<host>:/tmp/
```

Replace the placeholders with the actual SSH port, username and
hostname. If SSH uses its standard port, `-P <ssh-port>` can be omitted.

### 4.2 Extract the archive

Log in to the target host and extract the archive into a directory where
the operations team intends to keep the PDM folder:

``` bash
mkdir -p "$HOME/tools"
tar -xzf /tmp/pdm-v1-rhel-8.10-x86_64.tar.gz -C "$HOME/tools"
```

The extracted directory name depends on the archive's top-level folder.
Change into that directory:

``` bash
cd "$HOME/tools/pdm_release"
```

If the archive has a different folder name, use that name instead.

Check the package layout:

``` bash
find . -maxdepth 3 -type f -print
```

Do not move individual files out of the PDM folder. The executable,
configuration, diagnostic knowledge file and dashboard assets are
expected to remain together.

### 4.3 Check runtime dependencies

Run:

``` bash
ldd ./bin/pdm_sdk
```

Confirm that there are no `not found` entries. This check does not prove
that all kernel capabilities required by PDM are available; it only
checks dynamic-library resolution.

If the executable fails because a required GLIBC or library symbol
version is unavailable, stop here and use a compatible PDM build. Do not
attempt to work around ABI incompatibility by replacing the host's core
libraries.

## 5. Privileges and security

### Why elevated privileges are required

PDM uses eBPF to observe kernel and process activity. Loading BPF
programs, creating/accessing BPF maps and attaching tracing programs are
privileged operations. The exact permissions required depend on the
kernel, distribution and security configuration.

**For the current PDM V1 deployment, start PDM as root using `sudo`.** A
normal unprivileged account is not sufficient for the current deployment
model.

Example:

``` bash
sudo ./start-pdm.sh
```

The launcher starts the PDM executable with the package's `config.xml`
and sets the package directory as the working directory.

Do not assume that granting a single Linux capability is sufficient. A
narrower privilege model may be evaluated separately; it is not the
supported V1 operating procedure.

### Dashboard security in V1

The V1 dashboard includes HTTPS transport and single-credential login:

-   **HTTPS:** the embedded web server serves the dashboard over HTTPS.
    The listener is bound to `127.0.0.1` and TCP port `3737` by default.
-   **Certificate:** on first startup, PDM creates `cert/server.pem`
    containing a self-signed server certificate and private key. The
    certificate is RSA 3072-bit and is generated with a 365-day validity
    period. A valid existing certificate is reused. If the certificate
    material is missing, expired, invalid, corrupted or mismatched, PDM
    regenerates it. A customer-provided CA-signed certificate can also
    be used in place of the generated certificate.
-   **Certificate storage:** when PDM creates the certificate directory,
    it uses directory permissions `0700`; the certificate/key file is
    created with permissions `0600`. Keep the private key readable only
    by trusted administrators. Do not include generated certificate
    material in the release archive.
-   **Login:** dashboard access requires the single credential
    configured for that PDM build. The credential is embedded through
    the build-time authentication configuration; it is not stored in
    `config.xml` and must not be added to the release package or shared
    in plaintext.
-   **Sessions:** successful login creates a server-side session. A
    maximum of 8 concurrent sessions is supported. Sessions expire after
    15 minutes of inactivity, and restarting PDM invalidates all
    existing sessions.
-   **Failed login protection:** 5 consecutive failed login attempts
    cause a 5-minute login block. Restarting PDM resets this in-memory
    lockout. V1 does not provide a password-reset or account-recovery
    workflow.

The session cookie is configured with `Secure`, `HttpOnly` and
`SameSite=Strict` attributes. Authentication is required for dashboard
data and diagnostic API routes.

**V1 remains loopback-only.** HTTPS and login do not enable remote
network exposure. Do not change the listener to a non-loopback
interface, add a direct firewall/VirtualBox port-forward, or expose the
dashboard through a reverse proxy. Remote administration should use the
SSH tunnel described in Section 6.2. Non-loopback access is deferred to
a later release and requires separate access-control and security
review.

### Operational security guidance

-   Run PDM only on hosts where you are authorised to perform
    kernel-level diagnostics.
-   Ensure the PDM installation tree is writable only by the designated
    installation administrator or another explicitly trusted privileged
    account. Do not allow untrusted users to modify files that may later
    be executed with elevated privileges. Ownership and execution identity
    should follow the organisation's deployment model; root ownership is
    not universally required.
-   The process runs with elevated privileges; treat the package and its
    configuration as privileged software.
-   Protect the build-specific dashboard credential and private key. Do
    not include either in support bundles or public issue reports.
-   Follow your organisation's change-management and production
    troubleshooting procedures.

## 6. Start and stop PDM

### 6.1 Start

From the extracted PDM directory:

``` bash
sudo ./start-pdm.sh
```

Keep the terminal/session available so that startup messages can be
observed.

The startup sequence should report configuration loading, platform
capability discovery, provider registry/resolver initialisation and
subsequent monitoring initialisation.

If startup fails:

1.  Capture the complete console output.
2.  Check `ldd ./bin/pdm_sdk` for missing libraries.
3.  Confirm that the command was run through `sudo`.
4.  Confirm that the package directory structure has not been changed.
5.  Check the detected kernel capabilities and relevant host security
    restrictions.

Do not infer that a provider is available merely because the process
started. Review the capability/provider status reported by PDM.

### 6.2 Access the dashboard

PDM serves its dashboard through the embedded CivetWeb HTTPS server.
Start PDM first and keep the PDM process running while using the
dashboard:

``` bash
sudo ./start-pdm.sh
```

**V1 listener settings:** the dashboard listens on
`https://127.0.0.1:3737/` (loopback interface, TCP port `3737`). The
bind address and port are build defaults; they are not configured in
`config.xml`.

**Open a browser on the PDM host**

Open the following address in a browser running on the Linux host:

``` text
https://127.0.0.1:3737/
```

On first startup, PDM generates a self-signed certificate if no valid
certificate is already present. A browser may therefore display a
certificate trust warning. This is expected when using the generated
self-signed certificate. Verify that you are connecting to the intended
PDM host before proceeding. In managed environments, install/use a
customer CA-signed certificate trusted by the client browser.

After the dashboard loads, sign in using the single credential
provisioned for that PDM build. The credential is not supplied in
`config.xml`. Contact the PDM release/build administrator through the
approved secure channel if the credential has not been provided. Do not
place credentials in shell history, tickets, logs or support bundles.

**Access the dashboard from your workstation over SSH**

For remote administration, keep the dashboard bound to loopback and
create an SSH tunnel. For example, from the workstation:

``` bash
ssh -L 18080:127.0.0.1:3737 -p <SSH_PORT> <user>@<PDM_HOST>
```

Then open this address in the workstation's browser:

``` text
https://127.0.0.1:18080/
```

Replace `<SSH_PORT>`, `<user>` and `<PDM_HOST>` with the SSH connection
details for the PDM host. The tunnel forwards workstation port `18080`
to the PDM host's loopback listener at `127.0.0.1:3737`. Keep the SSH
session open while using the dashboard; closing it closes the tunnel.
The certificate generated by PDM is intended for `127.0.0.1` and
`localhost`; use the loopback address shown above rather than the remote
host name.

For a VirtualBox NAT setup using the earlier SSH port-forwarding
example, `<SSH_PORT>` would be `2222` and `<PDM_HOST>` would be
`127.0.0.1` when running the SSH command on the Windows host. Only the
SSH port needs a VirtualBox port-forwarding rule. Do not add a dashboard
port-forwarding rule.

**Security:** keep the dashboard bound to loopback. HTTPS and
authentication protect dashboard transport and access, but they do not
authorise exposing the listener to other network interfaces.
Non-loopback access is not part of V1.

### 6.3 Operating the dashboard

The dashboard provides an operational view of PDM and the processes
being monitored. The exact presentation can vary slightly with the
packaged build.

1.  **Check SDK and host status.** Review the system health panel and
    SDK status panel. The SDK status area reports detected capabilities
    and the evidence providers that are active. An unavailable
    capability or provider can limit which evidence and signals PDM can
    collect on that host.
2.  **Review the process list.** Find the application or userspace
    process you want to investigate. Use the process-list filter to
    narrow the list. The list is paginated to keep it manageable;
    navigate through the pages when the process is not on the current
    page. Process ordering prioritises userspace applications and
    resource usage.
3.  **Add a process for monitoring.** Select the target process using
    its PID. The V1 workflow adds processes individually; repeat the
    selection workflow to add additional processes. A process already
    being monitored should not be selected again. Confirm that the
    process appears in the monitored-process list.
4.  **Review collected signals and patterns.** Allow PDM time to collect
    evidence and evaluate signal windows. Review the signals and their
    temporal relationships rather than treating a single observation as
    a conclusion.
5.  **Interpret the hypothesis timeline.** Use the hypothesis timeline
    to inspect when diagnostic patterns were observed and which
    monitored process/PID and signals are associated with them. A
    hypothesis is a lead for investigation, not a guaranteed root-cause
    determination. Correlate it with application logs, metrics, traces,
    deployment changes and host-level evidence.
6.  **Export timeline data when needed.** Use the dashboard's CSV
    download action to save the available hypothesis timeline data for
    incident notes or further analysis. Treat exported data as
    diagnostic evidence and handle it according to your organisation's
    data-retention and security policies.

**Suggested SRE workflow**

-   Start PDM and verify that the SDK initialises successfully.
-   Check capability/provider status before interpreting missing
    signals.
-   Identify the affected application process and add it for monitoring.
-   Allow the configured collection and analysis windows to run.
-   Review the timeline and related signals around the reported incident
    period.
-   Validate the hypothesis using independent operational evidence.
-   Export the timeline CSV if it is useful for the incident record.
-   Stop PDM when the diagnostic session is complete.

PDM is designed to assist investigation; it does not automatically
identify a single definitive cause or perform remediation. Avoid drawing
conclusions from an empty timeline alone: first verify that the target
process is still running, is selected for monitoring, and that the
relevant providers are active.

### 6.4 Stop

Stop PDM using `Ctrl+C` in the terminal where it is running, if the
process is running in the foreground.

If it is running in another managed session, identify the correct PDM
process and stop it using your normal operational procedure. Avoid broad
process-kill commands that could affect unrelated processes.

## 7. Configuration and runtime data

-   `config.xml` contains the runtime configuration, including the
    database and signal/detector settings. The dashboard listener uses
    the build defaults `127.0.0.1:3737` and HTTPS; these settings are
    not configured in `config.xml` (see Section 6.2).
-   `cert/server.pem` is generated at runtime when a valid certificate
    is not already present. It contains the server certificate and
    private key. Keep it protected and do not include it in the release
    archive.
-   The dashboard login credential is configured at build time and is
    not stored in `config.xml`.
-   `pdm_linux_diagnostic_knowledge.xml` contains the Linux diagnostic
    knowledge catalogue used by the hypothesis layer.
-   `web/assets/` contains the dashboard's static assets.
-   `data/` is the local runtime-data directory.

Keep the configuration and diagnostic knowledge files in their expected
locations. Review configuration changes before starting PDM.

**Database lifecycle:** the current V1 database initialisation removes
the previous transient database before opening/initialising it. Do not
treat the SQLite database as durable historical storage. Export or
preserve any diagnostic output required for an incident record before
restarting PDM, using the supported dashboard/export functionality
available in the packaged build.

## 8. Third-party components and licences

PDM uses the following third-party components. Some are linked directly
by PDM; others are runtime dependencies of those components. The exact
versions supplied by the host operating system can vary by distribution.

  -----------------------------------------------------------------------
  Component               Purpose in/under PDM    Licence
  ----------------------- ----------------------- -----------------------
  libbpf                  Userspace library for   Dual-licensed: BSD
                          loading and interacting 2-Clause OR GNU LGPL
                          with eBPF programs      2.1

  elfutils libelf         ELF object handling;    LGPL 3.0+ OR GPL 2.0+
                          runtime dependency in   for the library
                          the eBPF library stack  components (check the
                                                  exact distro package
                                                  notices)

  zlib                    Compression dependency  zlib licence
                          used in the runtime     
                          library stack           

  libxml2                 XML configuration and   MIT
                          diagnostic knowledge    
                          parsing                 

  OpenSSL                 TLS/cryptographic       Apache License 2.0
                          library linked into the 
                          current build           

  CivetWeb                Embedded HTTP server    MIT
                          used by the dashboard   

  SQLite                  Embedded local database Public domain
                          engine                  
  -----------------------------------------------------------------------

### Licence and notice handling

-   The PDM package includes a `Licenses/` directory containing the
    third-party licence texts and `THIRD_PARTY_NOTICES.md`.
-   `Licenses/THIRD_PARTY_NOTICES.md` identifies the components, their
    licence families, upstream references and release-verification
    steps.
-   CivetWeb is statically linked into the PDM executable; it is not
    expected as a separate CivetWeb shared library at runtime.
-   The host supplies the dynamically linked runtime libraries unless
    the release package explicitly states otherwise.
-   The included inventory is a working component-level record. Before
    public redistribution, verify exact component versions, upstream
    copyright notices, build options and applicable licence obligations.
-   Complete the release checklist in `Licenses/THIRD_PARTY_NOTICES.md`
    before publishing the V1 archive.

## 9. Troubleshooting quick reference

  -------------------------------------------------------------------------
  Symptom                                  Checks
  ---------------------------------------- --------------------------------
  `Permission denied` or BPF load/attach   Confirm PDM was started with
  failure                                  `sudo`; inspect kernel
                                           capabilities and host security
                                           policy.

  `error while loading shared libraries`   Run `ldd ./bin/pdm_sdk`; install
                                           the compatible OS-provided
                                           runtime package or use a
                                           compatible PDM build.

  `GLIBC_x.y not found`                    The binary was built against a
                                           newer GLIBC ABI than the host
                                           provides. Use a build produced
                                           against a compatible baseline.
                                           Do not replace system GLIBC.

  A provider or signal is unavailable      Review the capability/provider
                                           status. Kernel features and
                                           tracing hooks vary by
                                           distribution and kernel.

  Dashboard assets or diagnostic knowledge Run `sudo ./start-pdm.sh` from
  cannot be found                          the extracted package; do not
                                           launch the binary from an
                                           unrelated working directory.
                                           Restore the original folder
                                           structure.

  Certificate cannot be created/read       Confirm PDM is running with the
                                           supported privileges and that
                                           the package directory is
                                           writable. Check permissions on
                                           `cert/` and `cert/server.pem`.

  Database cannot be created/opened        Check that the package's `data/`
                                           directory exists and is writable
                                           by the root-run process; inspect
                                           the database path in
                                           `config.xml`.

  Dashboard is not reachable remotely      V1 is intended for local access.
                                           Do not expose it by changing the
                                           bind address until the required
                                           access controls and security
                                           review are complete.
  -------------------------------------------------------------------------

## 10. Uninstall

PDM does not perform a system-wide installation. Stop the process and
remove the extracted PDM directory to remove the application package.

For example:

``` bash
rm -rf "$HOME/tools/pdm_release"
```

Use the actual extracted directory path. Ensure that any incident
evidence or files required by your organisation have been retained
before removal.

## 11. Support information to collect when raising an issue

Include the following information when reporting a PDM startup,
compatibility or diagnostic issue:

``` bash
cat /etc/os-release
uname -a
uname -m
ldd --version | head -1
ldd ./bin/pdm_sdk
test -r /sys/kernel/btf/vmlinux && echo "BTF available" || echo "BTF not available"
```

Also provide:

-   PDM package/build identifier.
-   Complete PDM startup output.
-   Detected platform capabilities and provider status.
-   Relevant configuration values (redact secrets or
    environment-specific information).
-   The affected process/workload context and the time the issue
    occurred.

Do not include credentials, private keys, tokens or sensitive
application data in support bundles.

------------------------------------------------------------------------

**Document status:** PDM V1 RHEL 8.10 x86_64 build-specific operator
guide. Before publishing, re-verify the archive filename and SHA-256, final
build/runtime dependency versions, dashboard port, credential handoff,
bundled licence notices and tested kernel combinations against the
RHEL 8.10 release archive.


## License
PDM - Process Dependency Model is licensed under
the Apache License, Version 2.0.

See the LICENSE file for details.

Third-party components and their respective licences
are documented in THIRD_PARTY_NOTICES.md.
