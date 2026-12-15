/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#define _POSIX_C_SOURCE 200809L

#include "pdm_auth.h"

#include <ctype.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#define PDM_AUTH_SALT_BYTES             16
#define PDM_AUTH_HASH_BYTES             32
#define PDM_AUTH_PBKDF2_ITERATIONS      600000
#define PDM_AUTH_MAX_FAILED_ATTEMPTS    5
#define PDM_AUTH_LOCKOUT_SECONDS        300
#define PDM_AUTH_SESSION_IDLE_SECONDS   900

typedef struct
{
    int active;
    char token[PDM_AUTH_SESSION_ID_HEX_LEN + 1];
    struct timespec last_activity;
} pdm_auth_session_t;

static pthread_mutex_t g_auth_mutex = PTHREAD_MUTEX_INITIALIZER;
static int g_auth_initialized;
static char g_auth_username[128];
static unsigned char g_auth_salt[PDM_AUTH_SALT_BYTES];
static unsigned char g_auth_expected_hash[PDM_AUTH_HASH_BYTES];

static unsigned int g_failed_attempts;
static struct timespec g_lockout_until;
static int g_lockout_active;

static pdm_auth_session_t g_sessions[PDM_AUTH_MAX_SESSIONS];

static int pdm_auth_monotonic_now(struct timespec *now)
{
    return clock_gettime(CLOCK_MONOTONIC, now);
}

static int pdm_auth_elapsed_seconds(const struct timespec *now,
                                    const struct timespec *then,
                                    unsigned int *elapsed)
{
    time_t seconds;
    long nanoseconds;

    if (now == NULL || then == NULL || elapsed == NULL)
        return -1;

    seconds = now->tv_sec - then->tv_sec;
    nanoseconds = now->tv_nsec - then->tv_nsec;

    if (nanoseconds < 0)
    {
        seconds--;
        nanoseconds += 1000000000L;
    }

    if (seconds < 0)
        return -1;

    if ((uint64_t)seconds > UINT32_MAX)
        *elapsed = UINT32_MAX;
    else
        *elapsed = (unsigned int)seconds;

    return 0;
}

static int pdm_auth_hex_decode(const char *hex,
                               unsigned char *output,
                               size_t output_length)
{
    size_t i;

    if (hex == NULL || output == NULL ||
        strlen(hex) != output_length * 2)
        return -1;

    for (i = 0; i < output_length; ++i)
    {
        unsigned int value;
        char pair[3];

        pair[0] = hex[i * 2];
        pair[1] = hex[i * 2 + 1];
        pair[2] = '\0';

        if (!isxdigit((unsigned char)pair[0]) ||
            !isxdigit((unsigned char)pair[1]))
            return -1;

        if (sscanf(pair, "%2x", &value) != 1)
            return -1;

        output[i] = (unsigned char)value;
    }

    return 0;
}

static void pdm_auth_hex_encode(const unsigned char *input,
                                size_t input_length,
                                char *output)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < input_length; ++i)
    {
        output[i * 2] = digits[(input[i] >> 4) & 0x0f];
        output[i * 2 + 1] = digits[input[i] & 0x0f];
    }

    output[input_length * 2] = '\0';
}

static int pdm_auth_password_matches(const char *password)
{
    unsigned char calculated_hash[PDM_AUTH_HASH_BYTES] = {0};
    size_t password_length;
    int matches = 0;

    if (password == NULL)
        return 0;

    password_length = strlen(password);
    if (password_length > INT_MAX)
        goto cleanup;

    if (PKCS5_PBKDF2_HMAC(password,
                          (int)password_length,
                          g_auth_salt,
                          sizeof(g_auth_salt),
                          PDM_AUTH_PBKDF2_ITERATIONS,
                          EVP_sha256(),
                          sizeof(calculated_hash),
                          calculated_hash) != 1)
        goto cleanup;

    matches = (CRYPTO_memcmp(calculated_hash,
                             g_auth_expected_hash,
                             sizeof(calculated_hash)) == 0);

cleanup:
    OPENSSL_cleanse(calculated_hash, sizeof(calculated_hash));
    return matches;
}

static void pdm_auth_clear_expired_sessions(const struct timespec *now)
{
    size_t i;

    for (i = 0; i < PDM_AUTH_MAX_SESSIONS; ++i)
    {
        unsigned int elapsed = 0;

        if (!g_sessions[i].active)
            continue;

        if (pdm_auth_elapsed_seconds(now,
                                     &g_sessions[i].last_activity,
                                     &elapsed) != 0 ||
            elapsed >= PDM_AUTH_SESSION_IDLE_SECONDS)
        {
            OPENSSL_cleanse(g_sessions[i].token,
                            sizeof(g_sessions[i].token));
            memset(&g_sessions[i], 0, sizeof(g_sessions[i]));
        }
    }
}

static int pdm_auth_create_session(char output[PDM_AUTH_SESSION_ID_HEX_LEN + 1])
{
    unsigned char random_bytes[PDM_AUTH_SESSION_ID_BYTES] = {0};
    struct timespec now;
    size_t i;
    size_t slot = PDM_AUTH_MAX_SESSIONS;

    if (RAND_bytes(random_bytes, sizeof(random_bytes)) != 1)
    {
        OPENSSL_cleanse(random_bytes, sizeof(random_bytes));
        return -1;
    }

    if (pdm_auth_monotonic_now(&now) != 0)
    {
        OPENSSL_cleanse(random_bytes, sizeof(random_bytes));
        return -1;
    }

    pdm_auth_clear_expired_sessions(&now);

    for (i = 0; i < PDM_AUTH_MAX_SESSIONS; ++i)
    {
        if (!g_sessions[i].active)
        {
            slot = i;
            break;
        }
    }

    if (slot == PDM_AUTH_MAX_SESSIONS)
    {
        OPENSSL_cleanse(random_bytes, sizeof(random_bytes));
        return -2;
    }

    pdm_auth_hex_encode(random_bytes, sizeof(random_bytes), output);
    OPENSSL_cleanse(random_bytes, sizeof(random_bytes));

    g_sessions[slot].active = 1;
    memcpy(g_sessions[slot].token, output, sizeof(g_sessions[slot].token));
    g_sessions[slot].last_activity = now;

    return 0;
}

int pdm_auth_init(const char *username,
                  const char *password_salt_hex,
                  const char *password_hash_hex)
{
    unsigned char salt[PDM_AUTH_SALT_BYTES] = {0};
    unsigned char hash[PDM_AUTH_HASH_BYTES] = {0};
    size_t username_length;
    int result = -1;

    if (username == NULL || password_salt_hex == NULL ||
        password_hash_hex == NULL)
        goto cleanup;

    username_length = strlen(username);
    if (username_length == 0 || username_length >= sizeof(g_auth_username))
        goto cleanup;

    if (pdm_auth_hex_decode(password_salt_hex,
                            salt,
                            sizeof(salt)) != 0 ||
        pdm_auth_hex_decode(password_hash_hex,
                            hash,
                            sizeof(hash)) != 0)
        goto cleanup;

    if (pthread_mutex_lock(&g_auth_mutex) != 0)
        goto cleanup;

    OPENSSL_cleanse(g_auth_expected_hash, sizeof(g_auth_expected_hash));
    OPENSSL_cleanse(g_auth_salt, sizeof(g_auth_salt));
    OPENSSL_cleanse(g_sessions, sizeof(g_sessions));

    memcpy(g_auth_username, username, username_length + 1);
    memcpy(g_auth_salt, salt, sizeof(salt));
    memcpy(g_auth_expected_hash, hash, sizeof(hash));

    g_failed_attempts = 0;
    g_lockout_active = 0;
    memset(&g_lockout_until, 0, sizeof(g_lockout_until));
    g_auth_initialized = 1;

    pthread_mutex_unlock(&g_auth_mutex);
    result = 0;

cleanup:
    OPENSSL_cleanse(salt, sizeof(salt));
    OPENSSL_cleanse(hash, sizeof(hash));
    return result;
}

pdm_auth_login_result_t pdm_auth_login(
    const char *username,
    const char *password,
    char session_id_out[PDM_AUTH_SESSION_ID_HEX_LEN + 1],
    unsigned int *retry_after_seconds)
{
    struct timespec now;
    unsigned int remaining = 0;
    int username_matches;
    int password_matches;
    pdm_auth_login_result_t result = PDM_AUTH_LOGIN_ERROR;

    if (retry_after_seconds != NULL)
        *retry_after_seconds = 0;

    if (username == NULL || password == NULL || session_id_out == NULL)
        return PDM_AUTH_LOGIN_ERROR;

    session_id_out[0] = '\0';

    if (pthread_mutex_lock(&g_auth_mutex) != 0)
        return PDM_AUTH_LOGIN_ERROR;

    if (!g_auth_initialized || pdm_auth_monotonic_now(&now) != 0)
        goto done;

    if (g_lockout_active)
    {
        if (now.tv_sec < g_lockout_until.tv_sec ||
            (now.tv_sec == g_lockout_until.tv_sec &&
             now.tv_nsec < g_lockout_until.tv_nsec))
        {
            time_t seconds = g_lockout_until.tv_sec - now.tv_sec;
            long nanos = g_lockout_until.tv_nsec - now.tv_nsec;

            if (nanos > 0)
                seconds++;
            if (seconds < 1)
                seconds = 1;

            remaining = (unsigned int)seconds;
            if (retry_after_seconds != NULL)
                *retry_after_seconds = remaining;

            result = PDM_AUTH_LOGIN_LOCKED;
            goto done;
        }

        g_lockout_active = 0;
        g_failed_attempts = 0;
    }

    username_matches =
        (strlen(username) == strlen(g_auth_username) &&
         CRYPTO_memcmp(username, g_auth_username,
                       strlen(g_auth_username)) == 0);

    /*
     * Always perform the password KDF for initialized accounts, including
     * an incorrect username, to reduce username-dependent timing variance.
     */
    password_matches = pdm_auth_password_matches(password);

    if (!username_matches || !password_matches)
    {
        g_failed_attempts++;

        if (g_failed_attempts >= PDM_AUTH_MAX_FAILED_ATTEMPTS)
        {
            g_lockout_until.tv_sec = now.tv_sec + PDM_AUTH_LOCKOUT_SECONDS;
            g_lockout_until.tv_nsec = now.tv_nsec;
            g_lockout_active = 1;
            if (retry_after_seconds != NULL)
                *retry_after_seconds = PDM_AUTH_LOCKOUT_SECONDS;
            result = PDM_AUTH_LOGIN_LOCKED;
        }
        else
        {
            result = PDM_AUTH_LOGIN_INVALID;
        }

        goto done;
    }

    int session_result = pdm_auth_create_session(session_id_out);

    if (session_result == -2)
    {
        result = PDM_AUTH_LOGIN_SESSION_LIMIT;
        goto done;
    }

    if (session_result != 0)
        goto done;

    g_failed_attempts = 0;
    g_lockout_active = 0;
    memset(&g_lockout_until, 0, sizeof(g_lockout_until));
    result = PDM_AUTH_LOGIN_OK;

done:
    pthread_mutex_unlock(&g_auth_mutex);
    return result;
}

int pdm_auth_validate_session(const char *session_id)
{
    struct timespec now;
    size_t i;
    int valid = 0;

    if (session_id == NULL ||
        strlen(session_id) != PDM_AUTH_SESSION_ID_HEX_LEN)
        return 0;

    for (size_t j = 0; j < PDM_AUTH_SESSION_ID_HEX_LEN; ++j)
    {
        if (!isxdigit((unsigned char)session_id[j]))
            return 0;
    }

    if (pthread_mutex_lock(&g_auth_mutex) != 0)
        return 0;

    if (!g_auth_initialized || pdm_auth_monotonic_now(&now) != 0)
        goto done;

    pdm_auth_clear_expired_sessions(&now);

    for (i = 0; i < PDM_AUTH_MAX_SESSIONS; ++i)
    {
        if (g_sessions[i].active &&
            CRYPTO_memcmp(session_id,
                          g_sessions[i].token,
                          PDM_AUTH_SESSION_ID_HEX_LEN) == 0)
        {
            g_sessions[i].last_activity = now;
            valid = 1;
            break;
        }
    }

done:
    pthread_mutex_unlock(&g_auth_mutex);
    return valid;
}

void pdm_auth_logout(const char *session_id)
{
    size_t i;

    if (session_id == NULL ||
        strlen(session_id) != PDM_AUTH_SESSION_ID_HEX_LEN)
        return;

    for (size_t j = 0; j < PDM_AUTH_SESSION_ID_HEX_LEN; ++j)
    {
        if (!isxdigit((unsigned char)session_id[j]))
            return;
    }

    if (pthread_mutex_lock(&g_auth_mutex) != 0)
        return;

    for (i = 0; i < PDM_AUTH_MAX_SESSIONS; ++i)
    {
        if (g_sessions[i].active &&
            CRYPTO_memcmp(session_id,
                          g_sessions[i].token,
                          PDM_AUTH_SESSION_ID_HEX_LEN) == 0)
        {
            OPENSSL_cleanse(g_sessions[i].token,
                            sizeof(g_sessions[i].token));
            memset(&g_sessions[i], 0, sizeof(g_sessions[i]));
            break;
        }
    }

    pthread_mutex_unlock(&g_auth_mutex);
}

void pdm_auth_shutdown(void)
{
    if (pthread_mutex_lock(&g_auth_mutex) != 0)
        return;

    OPENSSL_cleanse(g_auth_expected_hash, sizeof(g_auth_expected_hash));
    OPENSSL_cleanse(g_auth_salt, sizeof(g_auth_salt));
    OPENSSL_cleanse(g_auth_username, sizeof(g_auth_username));
    OPENSSL_cleanse(g_sessions, sizeof(g_sessions));

    g_failed_attempts = 0;
    g_lockout_active = 0;
    memset(&g_lockout_until, 0, sizeof(g_lockout_until));
    g_auth_initialized = 0;

    pthread_mutex_unlock(&g_auth_mutex);
}
