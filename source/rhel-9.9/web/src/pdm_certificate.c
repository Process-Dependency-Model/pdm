/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#define _POSIX_C_SOURCE 200809L

#include "pdm_certificate.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <openssl/asn1.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#define PDM_CERT_RSA_BITS       3072
#define PDM_CERT_VALID_DAYS     365
#define PDM_CERT_FILE_MODE      0600
#define PDM_CERT_DIR_MODE       0700

static void pdm_cert_log_error(const char *message)
{
    fprintf(stderr, "[PDM-CERT] ERROR: %s\n", message);
}

static void pdm_cert_log_openssl(const char *message)
{
    fprintf(stderr, "[PDM-CERT] ERROR: %s\n", message);
    ERR_print_errors_fp(stderr);
}

/*
 * Create every directory component in path. Existing components must
 * resolve to directories. This function is intended for trusted PDM
 * installation paths, not attacker-controlled paths.
 */
static int pdm_cert_mkdir_p(const char *path)
{
    char *copy;
    char *p;
    struct stat st;

    if (path == NULL || path[0] == '\0')
        return -1;

    copy = strdup(path);
    if (copy == NULL)
        return -1;

    /* Ignore a trailing slash while walking the path. */
    for (p = copy + 1; *p != '\0'; ++p)
    {
        if (*p != '/')
            continue;

        *p = '\0';

        if (mkdir(copy, PDM_CERT_DIR_MODE) != 0 && errno != EEXIST)
        {
            fprintf(stderr,
                    "[PDM-CERT] ERROR: Cannot create directory '%s': %s\n",
                    copy, strerror(errno));
            free(copy);
            return -1;
        }

        if (stat(copy, &st) != 0 || !S_ISDIR(st.st_mode))
        {
            fprintf(stderr,
                    "[PDM-CERT] ERROR: Path component '%s' is not a directory\n",
                    copy);
            free(copy);
            return -1;
        }

        *p = '/';
    }

    if (mkdir(copy, PDM_CERT_DIR_MODE) != 0 && errno != EEXIST)
    {
        fprintf(stderr,
                "[PDM-CERT] ERROR: Cannot create directory '%s': %s\n",
                copy, strerror(errno));
        free(copy);
        return -1;
    }

    if (stat(copy, &st) != 0 || !S_ISDIR(st.st_mode))
    {
        fprintf(stderr,
                "[PDM-CERT] ERROR: Certificate parent '%s' is not a directory\n",
                copy);
        free(copy);
        return -1;
    }

    free(copy);
    return 0;
}

static int pdm_cert_ensure_parent_directory(const char *file_path)
{
    char *copy;
    char *slash;
    int rc;

    copy = strdup(file_path);
    if (copy == NULL)
        return -1;

    slash = strrchr(copy, '/');
    if (slash == NULL)
    {
        free(copy);
        return 0; /* File in current working directory. */
    }

    if (slash == copy)
    {
        /* Parent is root. */
        free(copy);
        return 0;
    }

    *slash = '\0';
    rc = pdm_cert_mkdir_p(copy);
    free(copy);
    return rc;
}

static int pdm_cert_validate_pair(const char *path)
{
    FILE *fp = NULL;
    X509 *certificate = NULL;
    EVP_PKEY *private_key = NULL;
    int rc = -1;

    fp = fopen(path, "r");
    if (fp == NULL)
        return -1;

    certificate = PEM_read_X509(fp, NULL, NULL, NULL);
    if (certificate == NULL)
        goto cleanup;

    /*
     * PEM_read_PrivateKey scans the PEM stream for a private-key block.
     * Rewind so it can read the same combined PEM file independently.
     */
    if (fseek(fp, 0L, SEEK_SET) != 0)
        goto cleanup;

    private_key = PEM_read_PrivateKey(fp, NULL, NULL, NULL);
    if (private_key == NULL)
        goto cleanup;

    if (X509_check_private_key(certificate, private_key) != 1)
        goto cleanup;

    /* Reject expired and not-yet-valid certificates. */
    if (X509_cmp_current_time(X509_get0_notBefore(certificate)) >= 0)
        goto cleanup;

    if (X509_cmp_current_time(X509_get0_notAfter(certificate)) <= 0)
        goto cleanup;

    rc = 0;

cleanup:
    if (rc != 0)
        ERR_clear_error();

    EVP_PKEY_free(private_key);
    X509_free(certificate);
    fclose(fp);
    return rc;
}

static int pdm_cert_add_extension(
    X509 *certificate,
    int nid,
    const char *value)
{
    X509V3_CTX context;
    X509_EXTENSION *extension;
    int rc = -1;

    X509V3_set_ctx(&context,
                   certificate,
                   certificate,
                   NULL,
                   NULL,
                   0);

    extension = X509V3_EXT_conf_nid(
        NULL,
        &context,
        nid,
        (char *)value);

    if (extension == NULL)
        return -1;

    if (X509_add_ext(certificate, extension, -1) == 1)
        rc = 0;

    X509_EXTENSION_free(extension);
    return rc;
}

static int pdm_cert_generate_pair(
    EVP_PKEY **private_key_out,
    X509 **certificate_out)
{
    EVP_PKEY_CTX *key_context = NULL;
    EVP_PKEY *private_key = NULL;
    X509 *certificate = NULL;
    X509_NAME *subject;
    int rc = -1;

    key_context = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    if (key_context == NULL)
        goto cleanup;

    if (EVP_PKEY_keygen_init(key_context) <= 0)
        goto cleanup;

    if (EVP_PKEY_CTX_set_rsa_keygen_bits(
            key_context, PDM_CERT_RSA_BITS) <= 0)
        goto cleanup;

    if (EVP_PKEY_keygen(key_context, &private_key) <= 0)
        goto cleanup;

    certificate = X509_new();
    if (certificate == NULL)
        goto cleanup;

    if (X509_set_version(certificate, 2) != 1)
        goto cleanup;

    if (ASN1_INTEGER_set(X509_get_serialNumber(certificate),
                         (long)time(NULL)) != 1)
        goto cleanup;

    if (X509_gmtime_adj(X509_getm_notBefore(certificate), -60) == NULL)
        goto cleanup;

    if (X509_gmtime_adj(
            X509_getm_notAfter(certificate),
            (long)PDM_CERT_VALID_DAYS * 24L * 60L * 60L) == NULL)
        goto cleanup;

    if (X509_set_pubkey(certificate, private_key) != 1)
        goto cleanup;

    subject = X509_get_subject_name(certificate);
    if (subject == NULL)
        goto cleanup;

    if (X509_NAME_add_entry_by_txt(
            subject,
            "CN",
            MBSTRING_ASC,
            (const unsigned char *)"localhost",
            -1,
            -1,
            0) != 1)
        goto cleanup;

    if (X509_set_issuer_name(certificate, subject) != 1)
        goto cleanup;

    if (pdm_cert_add_extension(
            certificate,
            NID_basic_constraints,
            "critical,CA:FALSE") != 0)
        goto cleanup;

    if (pdm_cert_add_extension(
            certificate,
            NID_key_usage,
            "critical,digitalSignature,keyEncipherment") != 0)
        goto cleanup;

    if (pdm_cert_add_extension(
            certificate,
            NID_ext_key_usage,
            "serverAuth") != 0)
        goto cleanup;

    if (pdm_cert_add_extension(
            certificate,
            NID_subject_alt_name,
            "IP:127.0.0.1,DNS:localhost") != 0)
        goto cleanup;

    if (X509_sign(certificate, private_key, EVP_sha256()) <= 0)
        goto cleanup;

    *private_key_out = private_key;
    *certificate_out = certificate;
    private_key = NULL;
    certificate = NULL;
    rc = 0;

cleanup:
    if (rc != 0)
        pdm_cert_log_openssl("OpenSSL certificate/key generation failed");

    X509_free(certificate);
    EVP_PKEY_free(private_key);
    EVP_PKEY_CTX_free(key_context);
    return rc;
}

static int pdm_cert_write_atomic(
    const char *destination,
    X509 *certificate,
    EVP_PKEY *private_key)
{
    char *temporary_path = NULL;
    size_t template_length;
    int fd = -1;
    FILE *fp = NULL;
    int rc = -1;

    template_length = strlen(destination) + sizeof(".tmp.XXXXXX");
    temporary_path = malloc(template_length);
    if (temporary_path == NULL)
        return -1;

    if (snprintf(temporary_path,
                 template_length,
                 "%s.tmp.XXXXXX",
                 destination) < 0)
        goto cleanup;

    fd = mkstemp(temporary_path);
    if (fd < 0)
    {
        fprintf(stderr,
                "[PDM-CERT] ERROR: Cannot create temporary certificate: %s\n",
                strerror(errno));
        goto cleanup;
    }

    if (fchmod(fd, PDM_CERT_FILE_MODE) != 0)
    {
        fprintf(stderr,
                "[PDM-CERT] ERROR: Cannot secure temporary certificate: %s\n",
                strerror(errno));
        goto cleanup;
    }

    fp = fdopen(fd, "w");
    if (fp == NULL)
    {
        fprintf(stderr,
                "[PDM-CERT] ERROR: fdopen failed: %s\n",
                strerror(errno));
        goto cleanup;
    }
    fd = -1; /* FILE now owns the descriptor. */

    if (PEM_write_X509(fp, certificate) != 1 ||
        PEM_write_PrivateKey(fp, private_key, NULL, NULL, 0, NULL, NULL) != 1)
    {
        pdm_cert_log_openssl("Failed to write certificate PEM");
        goto cleanup;
    }

    if (fflush(fp) != 0 || fsync(fileno(fp)) != 0)
    {
        fprintf(stderr,
                "[PDM-CERT] ERROR: Failed to flush certificate file: %s\n",
                strerror(errno));
        goto cleanup;
    }

    if (fclose(fp) != 0)
    {
        fp = NULL;
        fprintf(stderr,
                "[PDM-CERT] ERROR: Failed to close certificate file: %s\n",
                strerror(errno));
        goto cleanup;
    }
    fp = NULL;

    /*
     * The temporary file is in the destination directory, so rename is
     * atomic on the same filesystem. The old file remains intact until
     * the complete replacement has been written successfully.
     */
    if (rename(temporary_path, destination) != 0)
    {
        fprintf(stderr,
                "[PDM-CERT] ERROR: Cannot install certificate '%s': %s\n",
                destination, strerror(errno));
        goto cleanup;
    }

    rc = 0;

cleanup:
    if (fp != NULL)
        fclose(fp);

    if (fd >= 0)
        close(fd);

    if (rc != 0 && temporary_path != NULL)
        unlink(temporary_path);

    free(temporary_path);
    return rc;
}

int pdm_certificate_ensure(const char *certificate_file)
{
    EVP_PKEY *private_key = NULL;
    X509 *certificate = NULL;
    int rc = -1;

    if (certificate_file == NULL || certificate_file[0] == '\0')
    {
        pdm_cert_log_error("Certificate file path is empty");
        return -1;
    }

    if (pdm_cert_ensure_parent_directory(certificate_file) != 0)
    {
        pdm_cert_log_error("Unable to create certificate directory");
        return -1;
    }

    if (access(certificate_file, F_OK) == 0)
    {
        if (pdm_cert_validate_pair(certificate_file) == 0)
        {
            /*
             * The PEM contains a private key. Tighten permissions even
             * when reusing an existing certificate.
             */
            if (chmod(certificate_file, PDM_CERT_FILE_MODE) != 0)
            {
                fprintf(stderr,
                        "[PDM-CERT] ERROR: Cannot set permissions on '%s': %s\n",
                        certificate_file, strerror(errno));
                return -1;
            }

            fprintf(stderr,
                    "[PDM-CERT] Existing certificate is valid; reusing '%s'\n",
                    certificate_file);
            return 0;
        }

        fprintf(stderr,
                "[PDM-CERT] WARNING: Existing certificate is missing its "
                "matching key, invalid, expired, or not yet valid. "
                "Generating a replacement.\n");
    }
    else if (errno != ENOENT)
    {
        fprintf(stderr,
                "[PDM-CERT] ERROR: Cannot access certificate '%s': %s\n",
                certificate_file, strerror(errno));
        return -1;
    }
    else
    {
        fprintf(stderr,
                "[PDM-CERT] No certificate found; generating a new pair.\n");
    }

    if (pdm_cert_generate_pair(&private_key, &certificate) != 0)
        goto cleanup;

    if (X509_check_private_key(certificate, private_key) != 1)
    {
        pdm_cert_log_openssl("Generated certificate/key pair did not validate");
        goto cleanup;
    }

    if (pdm_cert_write_atomic(
            certificate_file, certificate, private_key) != 0)
        goto cleanup;

    /*
     * Verify the installed file from disk before reporting success.
     */
    if (pdm_cert_validate_pair(certificate_file) != 0)
    {
        pdm_cert_log_error("Generated certificate failed post-write validation");
        goto cleanup;
    }

    fprintf(stderr,
            "[PDM-CERT] Generated a new self-signed certificate: %s "
            "(RSA %d-bit, valid for %d days)\n",
            certificate_file,
            PDM_CERT_RSA_BITS,
            PDM_CERT_VALID_DAYS);

    rc = 0;

cleanup:
    X509_free(certificate);
    EVP_PKEY_free(private_key);
    return rc;
}
