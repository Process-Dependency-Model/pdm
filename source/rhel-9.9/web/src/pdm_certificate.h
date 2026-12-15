/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_CERTIFICATE_H
#define PDM_CERTIFICATE_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Ensure that certificate_file contains a usable PEM server certificate
 * followed by its matching private key.
 *
 * Behaviour:
 *   - Creates the parent directory when necessary.
 *   - Reuses an existing certificate/key pair when it is valid and current.
 *   - Generates a replacement when the file is missing, invalid, expired,
 *     not yet valid, or the private key does not match the certificate.
 *   - Writes replacements atomically and restricts the PEM file to 0600.
 *
 * The generated self-signed certificate is valid for 365 days and contains
 * SAN entries for IP:127.0.0.1 and DNS:localhost.
 *
 * Returns:
 *    0 on success
 *   -1 on failure
 */
int pdm_certificate_ensure(const char *certificate_file);

#ifdef __cplusplus
}
#endif

#endif /* PDM_CERTIFICATE_H */
