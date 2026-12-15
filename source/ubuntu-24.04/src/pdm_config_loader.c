/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <float.h>

#include <libxml/parser.h>
#include <libxml/tree.h>

#include "pdm_config_loader.h"
#include "pdm_config.h"
#include "pdm_log.h"

static int parse_positive_int(const char *value, int *result)
{
    char *end = NULL;
    long parsed;

    if (!value || !result || value[0] == '-')
        return -1;

    errno = 0;
    parsed = strtol(value, &end, 10);

    if (end == value || errno == ERANGE ||
        parsed <= 0 || parsed > INT_MAX)
        return -1;

    while (*end && isspace((unsigned char)*end))
        end++;

    if (*end != '\0')
        return -1;

    *result = (int)parsed;
    return 0;
}

static int parse_nonnegative_int(const char *value, int *result)
{
    char *end = NULL;
    long parsed;

    if (!value || !result || value[0] == '-')
        return -1;

    errno = 0;
    parsed = strtol(value, &end, 10);

    if (end == value || errno == ERANGE ||
        parsed < 0 || parsed > INT_MAX)
        return -1;

    while (*end && isspace((unsigned char)*end))
        end++;

    if (*end != '\0')
        return -1;

    *result = (int)parsed;
    return 0;
}

static int parse_positive_u64(const char *value, uint64_t *result)
{
    char *end = NULL;
    unsigned long long parsed;

    if (!value || !result || value[0] == '-')
        return -1;

    errno = 0;
    parsed = strtoull(value, &end, 10);

    if (end == value || errno == ERANGE || parsed == 0)
        return -1;

    while (*end && isspace((unsigned char)*end))
        end++;

    if (*end != '\0' || parsed > UINT64_MAX)
        return -1;

    *result = (uint64_t)parsed;
    return 0;
}

static int parse_nonnegative_double(const char *value, double *result)
{
    char *end = NULL;
    double parsed;

    if (!value || !result)
        return -1;

    errno = 0;
    parsed = strtod(value, &end);

    if (end == value || errno == ERANGE ||
        !(parsed >= 0.0) || parsed > DBL_MAX)
        return -1;

    while (*end && isspace((unsigned char)*end))
        end++;

    if (*end != '\0')
        return -1;

    *result = parsed;
    return 0;
}

static int parse_ratio(const char *value, double *result)
{
    if (parse_nonnegative_double(value, result) != 0 ||
        *result > 1.0)
        return -1;

    return 0;
}

static int read_double_attr(xmlNode *node, const char *name,
                            double *target, int ratio)
{
    xmlChar *value = xmlGetProp(node, (const xmlChar *)name);
    int rc = 0;

    if (!value)
        return 0;

    rc = ratio
        ? parse_ratio((const char *)value, target)
        : parse_nonnegative_double((const char *)value, target);

    if (rc != 0)
        LOG_ERROR("Invalid detector configuration attribute %s='%s'",
                  name, (const char *)value);

    xmlFree(value);
    return rc;
}

static int read_int_attr(xmlNode *node, const char *name,
                         int *target, int allow_zero)
{
    xmlChar *value = xmlGetProp(node, (const xmlChar *)name);
    int rc = 0;

    if (!value)
        return 0;

    rc = allow_zero
        ? parse_nonnegative_int((const char *)value, target)
        : parse_positive_int((const char *)value, target);

    if (rc != 0)
        LOG_ERROR("Invalid detector configuration attribute %s='%s'",
                  name, (const char *)value);

    xmlFree(value);
    return rc;
}

static int read_u64_attr(xmlNode *node, const char *name, uint64_t *target)
{
    xmlChar *value = xmlGetProp(node, (const xmlChar *)name);
    int rc = 0;

    if (!value)
        return 0;

    rc = parse_positive_u64((const char *)value, target);

    if (rc != 0)
        LOG_ERROR("Invalid detector configuration attribute %s='%s'",
                  name, (const char *)value);

    xmlFree(value);
    return rc;
}

static int parse_detector_node(xmlNode *node, pdm_detector_config_t *config)
{
    const char *name = (const char *)node->name;

    if (strcmp(name, "memory-growth") == 0)
    {
        return read_double_attr(node, "min-growth-percent",
                                 &config->memory_growth_min_growth_percent, 0) ||
               read_double_attr(node, "min-positive-ratio",
                                 &config->memory_growth_min_positive_ratio, 1)
               ? -1 : 0;
    }
    if (strcmp(name, "thread-growth") == 0)
    {
        return read_int_attr(node, "min-growth",
                             &config->thread_growth_min_growth, 1) ||
               read_double_attr(node, "min-positive-ratio",
                                 &config->thread_growth_min_positive_ratio, 1)
               ? -1 : 0;
    }
    if (strcmp(name, "cpu-saturation") == 0)
    {
        return read_double_attr(node, "threshold-percent",
                                 &config->cpu_saturation_threshold_percent, 0) ||
               read_double_attr(node, "min-high-ratio",
                                 &config->cpu_saturation_min_high_ratio, 1)
               ? -1 : 0;
    }
    if (strcmp(name, "cpu-starvation") == 0)
    {
        return read_u64_attr(node, "delay-threshold-ns",
                             &config->cpu_starvation_delay_threshold_ns) ||
               read_double_attr(node, "min-high-ratio",
                                 &config->cpu_starvation_min_high_ratio, 1)
               ? -1 : 0;
    }
    if (strcmp(name, "io-stall") == 0)
    {
        return read_double_attr(node, "wait-threshold-ratio",
                                 &config->io_stall_wait_threshold_ratio, 1) ||
               read_double_attr(node, "min-high-ratio",
                                 &config->io_stall_min_high_ratio, 1)
               ? -1 : 0;
    }
    if (strcmp(name, "network-wait") == 0)
    {
        return read_double_attr(node, "wait-threshold-ratio",
                                 &config->network_wait_threshold_ratio, 1) ||
               read_double_attr(node, "min-high-ratio",
                                 &config->network_wait_min_high_ratio, 1)
               ? -1 : 0;
    }
    if (strcmp(name, "futex-block") == 0)
    {
        if (read_u64_attr(node, "window-sec",
                          &config->futex_block_window_sec) != 0)
            return -1;

        if (config->futex_block_window_sec >
            UINT64_MAX / 1000000000ULL)
        {
            LOG_ERROR("futex-block window-sec is too large");
            return -1;
        }

        return 0;
    }

    /* Unknown detector elements are ignored for forward compatibility. */
    return 0;
}

/*
 * Parse into local values first. Configuration is committed only after
 * every recognized setting has passed validation. Missing attributes
 * retain the compiled defaults/current values.
 */
int pdm_load_config(const char *file)
{
    xmlDoc *doc;
    xmlNode *root;
    char db_path[PDM_CONFIG_DB_PATH_MAX + 1];
    int interval_sec;
    int db_path_changed = 0;
    int interval_changed = 0;
    pdm_detector_config_t detector_config = *pdm_get_detector_config();
    int detector_config_changed = 0;
    int status = -1;

    if (!file || file[0] == '\0')
    {
        LOG_ERROR("Config file path is NULL or empty");
        return -1;
    }

    doc = xmlReadFile(file, NULL, 0);
    if (!doc)
    {
        LOG_ERROR("Failed to load XML: %s", file);
        return -1;
    }

    root = xmlDocGetRootElement(doc);
    if (!root || xmlStrcmp(root->name, (const xmlChar *)"pdm") != 0)
    {
        LOG_ERROR("Invalid or empty PDM configuration root");
        goto cleanup;
    }

    if (strlen(pdm_get_db_path()) > PDM_CONFIG_DB_PATH_MAX)
    {
        LOG_ERROR("Current database path exceeds supported length");
        goto cleanup;
    }

    memcpy(db_path, pdm_get_db_path(), strlen(pdm_get_db_path()) + 1);
    interval_sec = pdm_get_signal_engine_interval();

    for (xmlNode *node = root->children; node; node = node->next)
    {
        if (node->type != XML_ELEMENT_NODE)
            continue;

        if (xmlStrcmp(node->name, (const xmlChar *)"database") == 0)
        {
            xmlChar *path = xmlGetProp(node, (const xmlChar *)"path");
            if (path)
            {
                size_t path_len = strlen((const char *)path);
                if (path_len == 0 || path_len > PDM_CONFIG_DB_PATH_MAX)
                {
                    LOG_ERROR("Invalid database path length (maximum %d characters)",
                              PDM_CONFIG_DB_PATH_MAX);
                    xmlFree(path);
                    goto cleanup;
                }
                memcpy(db_path, path, path_len + 1);
                db_path_changed = 1;
                xmlFree(path);
            }
        }
        else if (xmlStrcmp(node->name, (const xmlChar *)"signal-engine") == 0)
        {
            xmlChar *interval = xmlGetProp(node, (const xmlChar *)"interval-sec");
            if (interval)
            {
                int parsed_interval;
                if (parse_positive_int((const char *)interval,
                                       &parsed_interval) != 0)
                {
                    LOG_ERROR("Invalid signal-engine interval: '%s'",
                              (const char *)interval);
                    xmlFree(interval);
                    goto cleanup;
                }
                interval_sec = parsed_interval;
                interval_changed = 1;
                xmlFree(interval);
            }
        }
        else if (xmlStrcmp(node->name, (const xmlChar *)"detectors") == 0)
        {
            for (xmlNode *detector = node->children;
                 detector; detector = detector->next)
            {
                if (detector->type != XML_ELEMENT_NODE)
                    continue;

                if (parse_detector_node(detector, &detector_config) != 0)
                    goto cleanup;

                detector_config_changed = 1;
            }
        }
    }

    /* Commit only after the entire configuration has been validated. */
    if (db_path_changed && pdm_set_db_path(db_path) != 0)
    {
        LOG_ERROR("Failed to apply database path");
        goto cleanup;
    }

    if (interval_changed)
        pdm_set_signal_engine_interval(interval_sec);

    if (detector_config_changed &&
        pdm_set_detector_config(&detector_config) != 0)
    {
        LOG_ERROR("Invalid detector configuration combination");
        goto cleanup;
    }

    status = 0;
    LOG_INFO("Configuration loaded successfully");

cleanup:
    xmlFreeDoc(doc);
    return status;
}
