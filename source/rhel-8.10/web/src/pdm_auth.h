/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_AUTH_H
#define PDM_AUTH_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PDM_AUTH_SESSION_ID_BYTES 32
#define PDM_AUTH_SESSION_ID_HEX_LEN (PDM_AUTH_SESSION_ID_BYTES * 2)
#define PDM_AUTH_MAX_SESSIONS 8

typedef enum
{
    PDM_AUTH_LOGIN_OK = 0,
    PDM_AUTH_LOGIN_INVALID = 1,
    PDM_AUTH_LOGIN_LOCKED = 2,
    PDM_AUTH_LOGIN_ERROR = -1,
    PDM_AUTH_LOGIN_SESSION_LIMIT = 3
} pdm_auth_login_result_t;

/*
 * Initialize the in-memory authentication service.
 *
 * password_salt_hex: 32 hexadecimal characters (16-byte salt).
 * password_hash_hex: 64 hexadecimal characters (PBKDF2-HMAC-SHA256 output).
 *
 * The expected hash is derived from the configured password using
 * PDM_AUTH_PBKDF2_ITERATIONS. The caller should supply compile-time
 * constants; do not store or pass a plaintext password here.
 *
 * Returns 0 on success, -1 on invalid configuration or initialization error.
 */
int pdm_auth_init(const char *username,
                  const char *password_salt_hex,
                  const char *password_hash_hex);

/*
 * Validate credentials and create a new in-memory session.
 *
 * On success, session_id_out receives a 64-character lowercase hex token
 * plus its terminating NUL. retry_after_seconds is set to zero.
 *
 * On lockout, returns PDM_AUTH_LOGIN_LOCKED and reports the remaining
 * cooldown in retry_after_seconds.
 */
pdm_auth_login_result_t pdm_auth_login(
    const char *username,
    const char *password,
    char session_id_out[PDM_AUTH_SESSION_ID_HEX_LEN + 1],
    unsigned int *retry_after_seconds);

/* Validate and refresh the inactivity timer for a session. */
int pdm_auth_validate_session(const char *session_id);

/* Invalidate one session. */
void pdm_auth_logout(const char *session_id);

/* Invalidate all sessions and reset failed-login throttling. */
void pdm_auth_shutdown(void);

#ifdef __cplusplus
}
#endif

#endif /* PDM_AUTH_H */
