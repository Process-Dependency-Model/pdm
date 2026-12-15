/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <unistd.h>
#include <limits.h>
#include <pthread.h>

#include "pdm_process_inventory.h"
#include "pdm_log.h"


/* =========================================================
 * Process Cache
 * ========================================================= */
static struct pdm_process_info
    process_cache[PDM_MAX_PROCESSES];


static int process_count = 0;

/* Protects both the published inventory and CPU delta tracking state. */
static pthread_mutex_t inventory_mutex = PTHREAD_MUTEX_INITIALIZER;


/* =========================================================
 * CPU Tracking Cache
 * ========================================================= */

#define PDM_CPU_AVERAGE_SAMPLES 6

typedef struct
{
    pid_t pid;

    unsigned long long last_proc_time;
    unsigned long long last_total_time;

    /* Rolling window of process/system CPU deltas. */
    unsigned long long proc_deltas[PDM_CPU_AVERAGE_SAMPLES];
    unsigned long long total_deltas[PDM_CPU_AVERAGE_SAMPLES];
    unsigned long long proc_delta_sum;
    unsigned long long total_delta_sum;
    unsigned int sample_count;
    unsigned int next_sample;

} pdm_cpu_state_t;


static pdm_cpu_state_t
    cpu_cache[PDM_MAX_PROCESSES];



/* =========================================================
 * Check Numeric Directory
 * ========================================================= */
static int is_pid_dir(const char *name)
{
    while (*name)
    {
        if (*name < '0' ||
            *name > '9')
            return 0;

        name++;
    }

    return 1;
}


/* =========================================================
 * Read Process Name
 * ========================================================= */
static void read_process_name(
        pid_t pid,
        char *buf,
        size_t size)
{
    char path[128];


    snprintf(
        path,
        sizeof(path),
        "/proc/%d/comm",
        pid);


    FILE *fp =
        fopen(path, "r");


    if (!fp)
    {
        strncpy(
            buf,
            "unknown",
            size);

        return;
    }


    if (fgets(
            buf,
            size,
            fp))
    {
        size_t len =
            strlen(buf);


        if (len > 0 &&
            buf[len - 1] == '\n')
        {
            buf[len - 1] = '\0';
        }
    }


    fclose(fp);
}



/* =========================================================
 * Read Executable Path
 * ========================================================= */
static void read_exe_path(
        pid_t pid,
        char *buf,
        size_t size)
{
    char path[128];


    snprintf(
        path,
        sizeof(path),
        "/proc/%d/exe",
        pid);


    ssize_t len =
        readlink(
            path,
            buf,
            size - 1);


    if (len < 0)
    {
        strncpy(
            buf,
            "unknown",
            size);

        return;
    }


    buf[len] = '\0';
}



/* =========================================================
 * Read RSS + Thread Count
 * ========================================================= */
static void read_status(
        pid_t pid,
        long *rss_kb,
        int *threads)
{
    char path[128];
    char line[256];


    *rss_kb = 0;
    *threads = 0;


    snprintf(
        path,
        sizeof(path),
        "/proc/%d/status",
        pid);


    FILE *fp =
        fopen(path, "r");


    if (!fp)
        return;


    while (fgets(
                line,
                sizeof(line),
                fp))
    {
        if (strncmp(
                line,
                "VmRSS:",
                6) == 0)
        {
            sscanf(
                line,
                "VmRSS: %ld",
                rss_kb);
        }


        else if (strncmp(
                    line,
                    "Threads:",
                    8) == 0)
        {
            sscanf(
                line,
                "Threads: %d",
                threads);
        }
    }


    fclose(fp);
}



/* =========================================================
 * Read Total System CPU Time
 * ========================================================= */
static unsigned long long read_total_cpu_time(void)
{
    FILE *fp;


    unsigned long long user = 0;
    unsigned long long nice = 0;
    unsigned long long system = 0;
    unsigned long long idle = 0;
    unsigned long long iowait = 0;
    unsigned long long irq = 0;
    unsigned long long softirq = 0;
    unsigned long long steal = 0;


    fp = fopen(
            "/proc/stat",
            "r");


    if (!fp)
        return 0;


    fscanf(
        fp,
        "cpu %llu %llu %llu %llu %llu %llu %llu %llu",
        &user,
        &nice,
        &system,
        &idle,
        &iowait,
        &irq,
        &softirq,
        &steal);


    fclose(fp);


    return user +
           nice +
           system +
           idle +
           iowait +
           irq +
           softirq +
           steal;
}



/* =========================================================
 * Read Process CPU Time
 * ========================================================= */
static unsigned long long read_process_cpu_time(pid_t pid)
{
    char path[128];
    char buf[1024];
    char *p;
    char *comm_end;

    unsigned long long utime = 0;
    unsigned long long stime = 0;

    snprintf(path, sizeof(path), "/proc/%d/stat", pid);

    FILE *fp = fopen(path, "r");
    if (!fp)
        return 0;

    if (!fgets(buf, sizeof(buf), fp))
    {
        fclose(fp);
        return 0;
    }

    fclose(fp);

    /*
     * Field 2 (comm) is enclosed in parentheses and may contain
     * spaces or parentheses. Locate its final closing parenthesis
     * rather than attempting to skip it with a whitespace parser.
     */
    comm_end = strrchr(buf, ')');
    if (!comm_end || comm_end[1] != ' ')
        return 0;

    /*
     * Parse fields 3 through 15. utime and stime are fields 14
     * and 15 respectively.
     */
    p = comm_end + 2;

    for (int field = 3; field <= 15; field++)
    {
        char *field_end;
        char saved;
        char *parse_end;
        unsigned long long value;

        while (*p == ' ')
            p++;

        if (*p == '\0' || *p == '\n')
            return 0;

        field_end = p;
        while (*field_end != '\0' &&
               *field_end != ' ' &&
               *field_end != '\n')
        {
            field_end++;
        }

        if (field == 14 || field == 15)
        {
            saved = *field_end;
            *field_end = '\0';

            value = strtoull(p, &parse_end, 10);

            if (parse_end == p || *parse_end != '\0')
            {
                *field_end = saved;
                return 0;
            }

            *field_end = saved;

            if (field == 14)
                utime = value;
            else
                stime = value;
        }

        p = field_end;
    }

    return utime + stime;
}


/* =========================================================
 * Calculate CPU %
 * ========================================================= */
static double calculate_cpu_percent(pid_t pid)
{
    unsigned long long proc_time = read_process_cpu_time(pid);
    unsigned long long total_time = read_total_cpu_time();

    for (int i = 0; i < PDM_MAX_PROCESSES; i++)
    {
        if (cpu_cache[i].pid == pid)
        {
            pdm_cpu_state_t *state = &cpu_cache[i];
            unsigned long long proc_delta;
            unsigned long long total_delta;
            long cpu_count;

            /*
             * Counter rollback can occur if a PID is reused or a
             * process-stat read fails. Re-baseline instead of
             * allowing unsigned subtraction to produce a spike.
             */
            if (proc_time < state->last_proc_time ||
                total_time < state->last_total_time)
            {
                state->last_proc_time = proc_time;
                state->last_total_time = total_time;
                state->proc_delta_sum = 0;
                state->total_delta_sum = 0;
                state->sample_count = 0;
                state->next_sample = 0;
                memset(state->proc_deltas, 0,
                       sizeof(state->proc_deltas));
                memset(state->total_deltas, 0,
                       sizeof(state->total_deltas));
                return 0.0;
            }

            proc_delta = proc_time - state->last_proc_time;
            total_delta = total_time - state->last_total_time;

            state->last_proc_time = proc_time;
            state->last_total_time = total_time;

            if (total_delta == 0)
                return 0.0;

            /*
             * Maintain a six-refresh rolling window. Summing the
             * deltas before calculating the ratio weights each
             * interval by its actual duration.
             */
            if (state->sample_count == PDM_CPU_AVERAGE_SAMPLES)
            {
                state->proc_delta_sum -=
                    state->proc_deltas[state->next_sample];
                state->total_delta_sum -=
                    state->total_deltas[state->next_sample];
            }
            else
            {
                state->sample_count++;
            }

            state->proc_deltas[state->next_sample] = proc_delta;
            state->total_deltas[state->next_sample] = total_delta;
            state->proc_delta_sum += proc_delta;
            state->total_delta_sum += total_delta;

            state->next_sample =
                (state->next_sample + 1) % PDM_CPU_AVERAGE_SAMPLES;

            if (state->total_delta_sum == 0)
                return 0.0;

            cpu_count = sysconf(_SC_NPROCESSORS_ONLN);
            if (cpu_count <= 0)
                return 0.0;

            return ((double)state->proc_delta_sum /
                    (double)state->total_delta_sum) *
                   100.0 * (double)cpu_count;
        }

        if (cpu_cache[i].pid == 0)
        {
            memset(&cpu_cache[i], 0, sizeof(cpu_cache[i]));
            cpu_cache[i].pid = pid;
            cpu_cache[i].last_proc_time = proc_time;
            cpu_cache[i].last_total_time = total_time;
            return 0.0;
        }
    }

    return 0.0;
}


/* =========================================================
 * Refresh Inventory
 * ========================================================= */
int pdm_refresh_process_inventory(void)
{
    DIR *dir;
    struct dirent *entry;
    int discovered = 0;

    /* Serialize refreshes and keep readers away from partially written data. */
    if (pthread_mutex_lock(&inventory_mutex) != 0)
        return -1;

    dir = opendir("/proc");
    if (!dir)
    {
        pthread_mutex_unlock(&inventory_mutex);
        LOG_ERROR("Failed to open /proc");
        return -1;
    }

    process_count = 0;


    while ((entry = readdir(dir)) != NULL)
    {
        if (!is_pid_dir(entry->d_name))
            continue;


        if (process_count >=
                PDM_MAX_PROCESSES)
            break;


        pid_t pid =
            atoi(entry->d_name);


        struct pdm_process_info *p =
            &process_cache[process_count];


        memset(
            p,
            0,
            sizeof(*p));


        p->pid = pid;


        read_process_name(
            pid,
            p->name,
            sizeof(p->name));


        read_exe_path(
            pid,
            p->exe_path,
            sizeof(p->exe_path));


        read_status(
            pid,
            &p->rss_kb,
            &p->thread_count);


        p->cpu_percent =
            calculate_cpu_percent(pid);


        process_count++;
    }

    discovered = process_count;
    closedir(dir);
    pthread_mutex_unlock(&inventory_mutex);


    LOG_INFO(
        "Discovered %d processes",
        discovered);

    return discovered;
}



/* =========================================================
 * Process Count
 * ========================================================= */
int pdm_get_process_count(void)
{
    int count;
    if (pthread_mutex_lock(&inventory_mutex) != 0)
        return -1;
    count = process_count;
    pthread_mutex_unlock(&inventory_mutex);
    return count;
}

/*
 * Copy a consistent inventory snapshot into caller-owned storage.
 * Returns number of entries copied, or -1 on error/insufficient capacity.
 * A NULL buffer is accepted only when capacity is zero (count query).
 */
int pdm_copy_process_inventory(struct pdm_process_info *buffer,
                               size_t capacity)
{
    int count;

    if (!buffer && capacity != 0)
        return -1;
    if (pthread_mutex_lock(&inventory_mutex) != 0)
        return -1;

    count = process_count;
    if (capacity < (size_t)count || (!buffer && count != 0)) {
        pthread_mutex_unlock(&inventory_mutex);
        return -1;
    }
    if (count > 0)
        memcpy(buffer, process_cache, (size_t)count * sizeof(*buffer));

    pthread_mutex_unlock(&inventory_mutex);
    return count;
}

/* Returns 0 if found, 1 if absent, -1 on synchronization error. */
int pdm_lookup_process(pid_t pid, struct pdm_process_info *out)
{
    if (pid <= 0 || !out)
        return -1;
    if (pthread_mutex_lock(&inventory_mutex) != 0)
        return -1;

    for (int i = 0; i < process_count; ++i) {
        if (process_cache[i].pid == pid) {
            *out = process_cache[i];
            pthread_mutex_unlock(&inventory_mutex);
            return 0;
        }
    }

    pthread_mutex_unlock(&inventory_mutex);
    return 1;
}

/*
 * Legacy borrowed-pointer API. Do not use concurrently with refresh.
 * Prefer pdm_copy_process_inventory() or pdm_lookup_process().
 */
const struct pdm_process_info *pdm_get_processes(void)
{
    return process_cache;
}