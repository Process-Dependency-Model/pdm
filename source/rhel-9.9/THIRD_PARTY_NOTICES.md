# PDM V1 --- Third-Party Notices

This directory accompanies the PDM V1 distribution. It identifies
third-party software used by PDM and its linked runtime dependency
stack, and points to the corresponding licence texts distributed in
`LICENSES/`.

The versions below reflect the Ubuntu 24.04.4 build environment unless
otherwise stated. Host-provided runtime dependency versions are not
universal across PDM target distributions.

## Component notices

  -----------------------------------------------------------------------------------------------------
  Component                 Version recorded Role / distribution Licence / notice
                                             model               
  ---------------- ------------------------- ------------------- --------------------------------------
  libbpf                               1.3.0 eBPF userspace      Dual licensed: LGPL-2.1-only OR
                                             library;            BSD-2-Clause. See
                                             dynamically linked  `LICENSES/LGPL-2.1.txt` and
                                             in the current      `LICENSES/BSD-2-Clause.txt`. The
                                             Ubuntu build        selected licensing route and
                                                                 applicable notices should be confirmed
                                                                 against the exact libbpf
                                                                 source/package used for each build.

  elfutils /              0.190-1.1ubuntu0.1 ELF support         elfutils uses file-specific licensing.
  libelf               (`libelf1t64`, Ubuntu dependency in the   The library is generally
                                    package) libbpf runtime      LGPL-3.0-or-later, while some
                                             stack; supplied by  files/headers may use LGPL-2.1 terms.
                                             the host OS in the  See `LICENSES/LGPL-3.0.txt` and
                                             current package     `LICENSES/LGPL-2.1.txt`. Verify the
                                             layout              installed package's copyright metadata
                                                                 for each target distribution.

  zlib               1:1.3.dfsg-3.1ubuntu2.3 Compression         zlib licence. See `LICENSES/Zlib.txt`.
                           (`zlib1g`, Ubuntu dependency;         
                                    package) supplied by the     
                                             host OS in the      
                                             current package     
                                             layout              

  libxml2                             2.9.14 XML configuration   MIT. See `LICENSES/MIT.txt`. Preserve
                                             and diagnostic      the copyright and attribution notices
                                             knowledge parsing;  from the exact upstream
                                             dynamically linked  source/package.
                                             in the current      
                                             Ubuntu build        

  OpenSSL                             3.0.13 TLS/cryptographic   Apache License 2.0. See
                                             dependency;         `LICENSES/Apache-2.0.txt`. Preserve
                                             dynamically linked  any OpenSSL-specific copyright,
                                             in the current      attribution and NOTICE material
                                             Ubuntu build        applicable to the exact
                                                                 source/package.

  CivetWeb          1.16.0 (project-declared Embedded HTTP       MIT. See `LICENSES/MIT.txt`. The
                                    version) server; statically  existing component inventory records
                                             incorporated into   these copyright notices: Copyright (c)
                                             the PDM executable  2013-2025 The CivetWeb developers;
                                                                 Copyright (c) 2004-2013 Sergey Lyubka;
                                                                 Copyright (c) 2013 No Face Press, LLC
                                                                 (Thomas Davis); Copyright (c) 2013
                                                                 F-Secure Corporation. Verify these
                                                                 against the exact source revision's
                                                                 `LICENSE.md` and preserve upstream
                                                                 notices. The project-declared version
                                                                 does not, by itself, identify an exact
                                                                 upstream commit.

  SQLite                              3.54.1 Embedded database   Public domain. See
                                             engine              `LICENSES/SQLite-Public-Domain.txt`.
                                                                 The supplied notice records SQLite's
                                                                 public-domain dedication; retain the
                                                                 upstream copyright/licensing
                                                                 information with the release.
  -----------------------------------------------------------------------------------------------------

## Licence text mapping

The following licence files are included in `LICENSES/`:

  -----------------------------------------------------------------------
  Licence file                        Purpose in this distribution
  ----------------------------------- -----------------------------------
  `Apache-2.0.txt`                    OpenSSL 3

  `BSD-2-Clause.txt`                  BSD-2-Clause alternative for libbpf

  `GPL-2.0.txt`                       Supplementary licence text
                                      referenced by the optional GPL-2.0
                                      route described in LGPL-2.1 Section
                                      3; it does not, by itself, identify
                                      a separate GPL-2.0 component in PDM

  `GPL-3.0.txt`                       GPL-3.0 terms incorporated by
                                      reference into LGPL-3.0

  `LGPL-2.1.txt`                      libbpf's LGPL-2.1 alternative and
                                      file-specific elfutils/libelf
                                      notices where applicable

  `LGPL-3.0.txt`                      elfutils/libelf files where the
                                      exact package metadata identifies
                                      LGPL-3.0 terms

  `MIT.txt`                           CivetWeb and libxml2

  `SQLite-Public-Domain.txt`          SQLite

  `Zlib.txt`                          zlib
  -----------------------------------------------------------------------

The GPL-2.0 and GPL-3.0 text files are included as supplementary licence
texts associated with the LGPL texts above. Their presence does not mean
that the PDM application or a separately identified PDM component is
licensed under GPL-2.0 or GPL-3.0. The current component inventory does
not identify a separate GPL-licensed component. If the source/package
inventory later identifies one, add it explicitly to the component table
with its exact version, copyright holder and applicable licence.

The generic MIT and Apache licence texts are licence terms, not
substitutes for component-specific upstream copyright notices. Preserve
the relevant upstream notices and any upstream NOTICE files where
applicable.

## Distribution model and scope

The current PDM executable statically incorporates CivetWeb. The current
Ubuntu build dynamically links libbpf, libxml2, OpenSSL and their
runtime dependencies. The shared libraries in the runtime dependency
stack are expected to be supplied by the target operating system; they
are not copied into the PDM folder under the current package layout.
SQLite is embedded in the executable.

The dependency versions recorded above are evidence from the Ubuntu
24.04.4 build environment. They must not be represented as the versions
installed on RHEL, Debian, Oracle Linux, SUSE or other target systems.
For each target build, record the actual package versions and inspect
the distribution's package copyright/licence metadata.

The licence obligations and notices required for redistribution depend
on the exact source versions, file-level licensing, build options and
whether a component is bundled, statically linked or dynamically linked.
This document is a technical inventory, not a legal opinion or a
substitute for review of the exact upstream source/package notices.

## Release checklist --- complete before publishing the V1 archive

1.  Record exact source tags/commits for libbpf, CivetWeb and SQLite,
    and exact package/source revisions for libxml2 and OpenSSL used by
    each target build. The CivetWeb version currently recorded (1.16.0)
    is project-declared; the exact upstream source revision remains to
    be established.
2.  Confirm the exact libbpf licensing notice and selected licence route
    for the source/package used in each build.
3.  Inspect the exact Ubuntu `libelf1t64` package copyright metadata and
    the corresponding libelf/elfutils package metadata on every
    supported target distribution. Confirm which LGPL text applies to
    the distributed files.
4.  Confirm whether libelf and zlib are only host-provided runtime
    dependencies for each target build and are not copied into the PDM
    archive.
5.  Preserve the upstream CivetWeb `LICENSE.md`, copyright notices and
    any applicable NOTICE material for the exact source revision
    statically incorporated into PDM.
6.  Preserve the exact upstream copyright and licence notices for
    libxml2, OpenSSL and any other source code statically incorporated
    into PDM.
7.  Confirm that the SQLite 3.54.1 amalgamation/source used in the final
    executable matches the version recorded here.
8.  Keep `GPL-2.0.txt` and `GPL-3.0.txt` as supplementary LGPL-related
    texts only if that is the intended packaging policy. Do not describe
    PDM as GPL-licensed on the basis of these files. If a component is
    found to be separately GPL-licensed, identify it explicitly and
    review its redistribution/source obligations.
9.  If any shared library is bundled into the archive in a future build,
    add its exact upstream licence and copyright notices here.
10. Review LGPL obligations for the exact libbpf/libelf versions and the
    applicable linking/distribution arrangement before public
    redistribution.

## Upstream references

-   libbpf licence: https://github.com/libbpf/libbpf/blob/master/LICENSE
-   elfutils project and release sources:
    https://sourceware.org/elfutils/
-   libxml2: https://gitlab.gnome.org/GNOME/libxml2
-   OpenSSL licence: https://www.openssl.org/source/license.html
-   CivetWeb licence:
    https://github.com/civetweb/civetweb/blob/master/LICENSE.md
-   SQLite copyright/licence: https://sqlite.org/copyright.html
-   SPDX licence texts:
    https://github.com/spdx/license-list-data/tree/main/text
