/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include "pdm_web_routes.h"
#include "pdm_auth.h"

#include <civetweb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <ctype.h>
#include <inttypes.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <stdarg.h>
#include <sqlite3.h>
extern sqlite3 *db;
#include <unistd.h>
#include <sys/utsname.h>

#include "pdm_process_inventory.h"
#include "pdm_process_selector.h"
#include "pdm_storage_process.h"
#include "pdm_monitored_process.h"
#include "pdm_provider_resolver.h"
#include "pdm_capability_manager.h"
#include "pdm_storage_query.h"
#include "pdm_temporal_graph_assembler.h"
#include "pdm_interpretation_storage.h"

#ifndef PDM_WEB_ASSET_DIR
#define PDM_WEB_ASSET_DIR "web/assets"
#endif
#define PDM_WEB_MAX_ASSET_SIZE (1024U * 1024U)
#define PDM_API_BODY_MAX 4096
#define PDM_API_JSON_MAX (2U * 1024U * 1024U)
/* Conservative bounded history slice. Worst-case JSON escaping is handled by
 * checking every append against the dedicated response capacity. */
#define PDM_TEMPORAL_GRAPH_MAX_OBSERVATIONS 64U
#define PDM_TEMPORAL_GRAPH_JSON_MAX (8U * 1024U * 1024U)

static int send_response(struct mg_connection *c, int status,
                         const char *reason, const char *type,
                         const void *body, size_t len)
{
    if (mg_printf(c, "HTTP/1.1 %d %s\r\nContent-Type: %s\r\n"
                  "Content-Length: %zu\r\nX-Content-Type-Options: nosniff\r\n"
                  "Referrer-Policy: no-referrer\r\n"
                  "Cache-Control: no-store\r\nConnection: close\r\n\r\n",
                  status, reason, type, len) < 0) return 1;
    if (len && mg_write(c, body, len) != (int)len) return 1;
    return 1;
}
static int json_reply(struct mg_connection *c, int status,
                      const char *reason, const char *json)
{
    return send_response(c,status,reason,"application/json; charset=utf-8",
                         json,strlen(json));
}

#define PDM_AUTH_COOKIE_NAME "PDM_SESSION"
#define PDM_AUTH_COOKIE_MAX_AGE 900
#define PDM_AUTH_USERNAME_MAX 127
#define PDM_AUTH_PASSWORD_MAX 1024

static int auth_method_is(struct mg_connection *c, const char *method)
{
    const struct mg_request_info *ri = mg_get_request_info(c);
    return ri && ri->request_method && strcmp(ri->request_method, method) == 0;
}

static int auth_require_method(struct mg_connection *c, const char *method)
{
    if (auth_method_is(c, method))
        return 0;

    send_response(c, 405, "Method Not Allowed", "text/plain",
                  "Method Not Allowed\\n", 19);
    return 1;
}

/* Extract only the exact PDM_SESSION cookie; never log or expose its value. */
static int auth_get_cookie(struct mg_connection *c,
                           char out[PDM_AUTH_SESSION_ID_HEX_LEN + 1])
{
    const struct mg_request_info *ri = mg_get_request_info(c);
    int i;
    int found = 0;

    if (!ri || !out)
        return 0;

    out[0] = '\0';

    for (i = 0; i < ri->num_headers; ++i) {
        const char *name = ri->http_headers[i].name;
        const char *value = ri->http_headers[i].value;
        const char *p;

        if (!name || !value || strcasecmp(name, "Cookie") != 0)
            continue;

        p = value;
        while (*p) {
            const char *start, *end;
            size_t n;

            while (*p == ';' || isspace((unsigned char)*p))
                ++p;

            if (!*p)
                break;

            start = p;
            while (*p && *p != ';' && *p != '=')
                ++p;

            if (*p != '=') {
                while (*p && *p != ';')
                    ++p;
                continue;
            }

            end = p;
            ++p;
            while (isspace((unsigned char)*p))
                ++p;

            if ((size_t)(end - start) ==
                    sizeof(PDM_AUTH_COOKIE_NAME) - 1 &&
                memcmp(start, PDM_AUTH_COOKIE_NAME,
                       sizeof(PDM_AUTH_COOKIE_NAME) - 1) == 0) {
                const char *v = p;

                while (*p && *p != ';')
                    ++p;

                end = p;
                while (end > v && isspace((unsigned char)end[-1]))
                    --end;

                n = (size_t)(end - v);

                /* Reject malformed values and duplicate session cookies. */
                if (n != PDM_AUTH_SESSION_ID_HEX_LEN || found) {
                    OPENSSL_cleanse(out,
                                    PDM_AUTH_SESSION_ID_HEX_LEN + 1);
                    return 0;
                }

                for (size_t j = 0; j < n; ++j) {
                    if (!isxdigit((unsigned char)v[j])) {
                        OPENSSL_cleanse(out,
                                        PDM_AUTH_SESSION_ID_HEX_LEN + 1);
                        return 0;
                    }
                }

                memcpy(out, v, n);
                out[n] = '\0';
                found = 1;
            }

            while (*p && *p != ';')
                ++p;
        }
    }

    return found;
}

static int auth_session_valid(struct mg_connection *c)
{
    char token[PDM_AUTH_SESSION_ID_HEX_LEN + 1];
    int valid = auth_get_cookie(c, token) && pdm_auth_validate_session(token);
    OPENSSL_cleanse(token, sizeof(token));
    return valid;
}

/* Reject diagnostic requests unless they carry a currently valid session. */
static int auth_require_session(struct mg_connection *c)
{
    if (auth_session_valid(c))
        return 0;
    json_reply(c, 401, "Unauthorized", "{\"error\":\"authentication_required\"}");
    return 1;
}

static int auth_send_cookie_response(struct mg_connection *c, int status,
                                     const char *reason, const char *json,
                                     const char *cookie_value, int clear_cookie)
{
    size_t len = strlen(json);
    int rc;

    if (clear_cookie) {
        rc = mg_printf(c,
            "HTTP/1.1 %d %s\r\nContent-Type: application/json; charset=utf-8\r\n"
            "Content-Length: %zu\r\nSet-Cookie: %s=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0\r\n"
            "X-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n"
            "Referrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
            status, reason, len, PDM_AUTH_COOKIE_NAME);
    } else if (cookie_value) {
        rc = mg_printf(c,
            "HTTP/1.1 %d %s\r\nContent-Type: application/json; charset=utf-8\r\n"
            "Content-Length: %zu\r\nSet-Cookie: %s=%s; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=%d\r\n"
            "X-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n"
            "Referrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
            status, reason, len, PDM_AUTH_COOKIE_NAME, cookie_value,
            PDM_AUTH_COOKIE_MAX_AGE);
    } else {
        return json_reply(c, status, reason, json);
    }

    if (rc < 0)
        return 1;

    if (len && mg_write(c, json, (int)len) != (int)len)
        return 1;

    return 1;
}

/* Minimal bounded JSON parser for the two string fields accepted by login. */
static void auth_skip_ws(const char **p)
{
    while (**p && isspace((unsigned char)**p)) ++*p;
}

static int auth_hex4(const char *p, unsigned int *value)
{
    unsigned int v = 0;
    for (int i = 0; i < 4; ++i) {
        unsigned char c = (unsigned char)p[i];
        unsigned int d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else return -1;
        v = (v << 4) | d;
    }
    *value = v;
    return 0;
}

static int auth_append_utf8(char *out, size_t cap, size_t *used, unsigned int cp)
{
    unsigned char b[4]; size_t n;
    if (cp == 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return -1;
    if (cp <= 0x7f) { b[0] = (unsigned char)cp; n = 1; }
    else if (cp <= 0x7ff) { b[0] = 0xc0 | (cp >> 6); b[1] = 0x80 | (cp & 0x3f); n = 2; }
    else if (cp <= 0xffff) { b[0] = 0xe0 | (cp >> 12); b[1] = 0x80 | ((cp >> 6) & 0x3f); b[2] = 0x80 | (cp & 0x3f); n = 3; }
    else { b[0] = 0xf0 | (cp >> 18); b[1] = 0x80 | ((cp >> 12) & 0x3f); b[2] = 0x80 | ((cp >> 6) & 0x3f); b[3] = 0x80 | (cp & 0x3f); n = 4; }
    if (*used + n >= cap) return -1;
    memcpy(out + *used, b, n); *used += n; return 0;
}

static int auth_json_string(const char **p, char *out, size_t cap)
{
    size_t used = 0;
    if (**p != '"') return -1;
    ++*p;
    while (**p && **p != '"') {
        unsigned char c = (unsigned char)*(*p)++;
        if (c == '\\') {
            char e = *(*p)++;
            switch (e) {
            case '"': case '\\': case '/': c = (unsigned char)e; break;
            case 'b': c = '\b'; break; case 'f': c = '\f'; break;
            case 'n': c = '\n'; break; case 'r': c = '\r'; break; case 't': c = '\t'; break;
            case 'u': {
                unsigned int cp;
                if (strlen(*p) < 4 || auth_hex4(*p, &cp) != 0) return -1;
                *p += 4;
                if (cp >= 0xd800 && cp <= 0xdbff) {
                    unsigned int low;
                    if ((*p)[0] != '\\' || (*p)[1] != 'u' || strlen(*p + 2) < 4 || auth_hex4(*p + 2, &low) != 0 || low < 0xdc00 || low > 0xdfff) return -1;
                    *p += 6; cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
                } else if (cp >= 0xdc00 && cp <= 0xdfff) return -1;
                if (auth_append_utf8(out, cap, &used, cp) != 0) return -1;
                continue;
            }
            default: return -1;
            }
        } else if (c < 0x20) return -1;
        if (used + 1 >= cap) return -1;
        out[used++] = (char)c;
    }
    if (**p != '"') return -1;
    ++*p; out[used] = '\0'; return 0;
}

static int auth_parse_login_body(struct mg_connection *c,
                                 char username[PDM_AUTH_USERNAME_MAX + 1],
                                 char password[PDM_AUTH_PASSWORD_MAX + 1])
{
    const struct mg_request_info *ri = mg_get_request_info(c);
    char body[PDM_API_BODY_MAX + 1] = {0};
    char key[32] = {0};
    char value[PDM_AUTH_PASSWORD_MAX + 1] = {0};
    const char *p = NULL;
    long long remain;
    size_t off = 0;
    int have_user = 0, have_pass = 0;
    int result = -1;

    if (!ri || ri->content_length <= 0 ||
        ri->content_length > PDM_API_BODY_MAX)
        goto cleanup;

    remain = ri->content_length;
    while (remain > 0) {
        int n = mg_read(c, body + off, (size_t)remain);
        if (n <= 0)
            goto cleanup;
        off += (size_t)n;
        remain -= n;
    }

    body[off] = '\0';
    p = body;
    auth_skip_ws(&p);
    if (*p++ != '{')
        goto cleanup;

    auth_skip_ws(&p);
    while (*p && *p != '}') {
        if (auth_json_string(&p, key, sizeof(key)) != 0)
            goto cleanup;

        auth_skip_ws(&p);
        if (*p++ != ':')
            goto cleanup;
        auth_skip_ws(&p);

        if (auth_json_string(&p, value, sizeof(value)) != 0)
            goto cleanup;

        if (strcmp(key, "username") == 0) {
            if (have_user || strlen(value) > PDM_AUTH_USERNAME_MAX)
                goto cleanup;
            memcpy(username, value, strlen(value) + 1);
            have_user = 1;
        } else if (strcmp(key, "password") == 0) {
            if (have_pass || strlen(value) > PDM_AUTH_PASSWORD_MAX)
                goto cleanup;
            memcpy(password, value, strlen(value) + 1);
            have_pass = 1;
        }

        OPENSSL_cleanse(key, sizeof(key));
        OPENSSL_cleanse(value, sizeof(value));

        auth_skip_ws(&p);
        if (*p == ',') {
            ++p;
            auth_skip_ws(&p);
            continue;
        }
        if (*p != '}')
            goto cleanup;
    }

    if (*p++ != '}')
        goto cleanup;

    auth_skip_ws(&p);
    if (*p == '\0' && have_user && have_pass &&
        username[0] != '\0' && password[0] != '\0')
        result = 0;

cleanup:
    OPENSSL_cleanse(value, sizeof(value));
    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_cleanse(body, sizeof(body));
    if (result != 0) {
        OPENSSL_cleanse(username, PDM_AUTH_USERNAME_MAX + 1);
        OPENSSL_cleanse(password, PDM_AUTH_PASSWORD_MAX + 1);
    }
    return result;
}

static int auth_send_retry_response(struct mg_connection *c, unsigned int retry,
                                    const char *json)
{
    size_t len = strlen(json);
    if (mg_printf(c,"HTTP/1.1 429 Too Many Requests\r\n"
                    "Content-Type: application/json; charset=utf-8\r\n"
                    "Content-Length: %zu\r\nRetry-After: %u\r\n"
                    "X-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n"
                    "Referrer-Policy: no-referrer\r\n"
                    "Connection: close\r\n\r\n",len,retry) < 0) return 1;
    if (len && mg_write(c, json, (int)len) != (int)len)
        return 1;
    return 1;
}

static int auth_login_handler(struct mg_connection *c, void *ud)
{
    char username[PDM_AUTH_USERNAME_MAX + 1] = {0};
    char password[PDM_AUTH_PASSWORD_MAX + 1] = {0};
    char token[PDM_AUTH_SESSION_ID_HEX_LEN + 1] = {0};
    char response[128];
    unsigned int retry = 0;
    pdm_auth_login_result_t result;
    int rc; (void)ud;
    if (!auth_method_is(c, "POST")) return send_response(c,405,"Method Not Allowed","text/plain","Method Not Allowed\n",19);
    if (auth_parse_login_body(c, username, password) != 0) {
        OPENSSL_cleanse(password, sizeof(password));
        OPENSSL_cleanse(username, sizeof(username));
        return json_reply(c,400,"Bad Request","{\"error\":\"invalid_login_request\"}");
    }
    result = pdm_auth_login(username, password, token, &retry);
    OPENSSL_cleanse(password, sizeof(password));
    OPENSSL_cleanse(username, sizeof(username));
    if (result == PDM_AUTH_LOGIN_OK) {
        rc = auth_send_cookie_response(c,200,"OK","{\"ok\":true}",token,0);
        OPENSSL_cleanse(token, sizeof(token)); return rc;
    }
    OPENSSL_cleanse(token, sizeof(token));
    if (result == PDM_AUTH_LOGIN_INVALID)
        return json_reply(c,401,"Unauthorized","{\"error\":\"invalid_credentials\"}");
    if (result == PDM_AUTH_LOGIN_LOCKED) {
        snprintf(response,sizeof(response),"{\"error\":\"too_many_attempts\",\"retry_after_seconds\":%u}",retry);
        return auth_send_retry_response(c, retry, response);
    }
    if (result == PDM_AUTH_LOGIN_SESSION_LIMIT)
    return json_reply(c, 503, "Service Unavailable",
                      "{\"error\":\"session_limit_reached\"}");
    return json_reply(c,500,"Internal Server Error","{\"error\":\"authentication_unavailable\"}");
}

static int auth_logout_handler(struct mg_connection *c, void *ud)
{
    char token[PDM_AUTH_SESSION_ID_HEX_LEN + 1]; (void)ud;
    if (!auth_method_is(c,"POST")) return send_response(c,405,"Method Not Allowed","text/plain","Method Not Allowed\n",19);
    if (auth_get_cookie(c,token)) pdm_auth_logout(token);
    OPENSSL_cleanse(token, sizeof(token));
    return auth_send_cookie_response(c,200,"OK","{\"ok\":true}",NULL,1);
}

static int auth_session_handler(struct mg_connection *c, void *ud)
{
    (void)ud;
    if (!auth_method_is(c,"GET")) return send_response(c,405,"Method Not Allowed","text/plain","Method Not Allowed\n",19);
    return json_reply(c,200,"OK",auth_session_valid(c) ? "{\"authenticated\":true}" : "{\"authenticated\":false}");
}
static int serve_asset(struct mg_connection *c,const char *name,const char *type)
{
    char path[4096]; FILE *f; long n; unsigned char *b; size_t got;
    if (snprintf(path,sizeof(path),"%s/%s",PDM_WEB_ASSET_DIR,name)>=(int)sizeof(path))
        return send_response(c,500,"Internal Server Error","text/plain","Asset path error\n",16);
    f=fopen(path,"rb");
    if(!f) return send_response(c,404,"Not Found","text/plain","Asset not found\n",16);
    if(fseek(f,0,SEEK_END)|| (n=ftell(f))<0 || n>(long)PDM_WEB_MAX_ASSET_SIZE || fseek(f,0,SEEK_SET)){
        fclose(f); return send_response(c,500,"Internal Server Error","text/plain","Invalid asset\n",14);
    }
    b=malloc(n?(size_t)n:1); if(!b){fclose(f);return send_response(c,500,"Internal Server Error","text/plain","Out of memory\n",14);}
    got=fread(b,1,(size_t)n,f); fclose(f);
    if(got!=(size_t)n){free(b);return send_response(c,500,"Internal Server Error","text/plain","Asset read failed\n",18);}
    send_response(c,200,"OK",type,b,got); free(b); return 1;
}
static int append(char *dst,size_t cap,size_t *used,const char *fmt, ...)
{
    va_list ap; int n;
    if(*used>=cap)return -1;
    va_start(ap,fmt); n=vsnprintf(dst+*used,cap-*used,fmt,ap); va_end(ap);
    if(n<0 || (size_t)n>=cap-*used)return -1;
    *used+=(size_t)n; return 0;
}
static int json_string(char *dst,size_t cap,size_t *used,const char *s)
{
    const unsigned char *p=(const unsigned char *)(s?s:"");
    if(append(dst,cap,used,"\"")<0)return -1;
    for(;*p;p++){
        if(*p=='"'||*p=='\\'){if(append(dst,cap,used,"\\%c",*p)<0)return -1;}
        else if(*p<0x20){if(append(dst,cap,used,"\\u%04x",*p)<0)return -1;}
        else if(append(dst,cap,used,"%c",*p)<0)return -1;
    }
    return append(dst,cap,used,"\"");
}
/* Resolve already-selected M-set entry IDs to catalogue descriptions. */
static int append_mset_descriptions(char *dst,size_t cap,size_t *used,const char *matches)
{
    const char *p=matches; int first=1; sqlite3_stmt *st=NULL;
    if(append(dst,cap,used,"[")<0)return -1;
    if(!matches || !*matches) return append(dst,cap,used,"]");
    if(sqlite3_prepare_v2(db,"SELECT description FROM pdm_mset WHERE entry_id=?1",-1,&st,NULL)!=SQLITE_OK)return -1;
    while((p=strstr(p,"\"entry_id\""))!=NULL){
        const char *colon=strchr(p,':'); if(!colon)break; p=colon+1;
        while(*p && isspace((unsigned char)*p))p++;
        if(*p!='\"')continue; p++; const char *end=strchr(p,'\"'); if(!end)break;
        size_t len=(size_t)(end-p); if(!len||len>255){p=end+1;continue;}
        char id[256];memcpy(id,p,len);id[len]=0;p=end+1;
        sqlite3_reset(st);sqlite3_clear_bindings(st);sqlite3_bind_text(st,1,id,-1,SQLITE_TRANSIENT);
        if(sqlite3_step(st)==SQLITE_ROW){
            const unsigned char *desc=sqlite3_column_text(st,0);
            if(!first&&append(dst,cap,used,",")<0){sqlite3_finalize(st);return -1;}
            if(append(dst,cap,used,"{\"entry_id\":")<0||json_string(dst,cap,used,id)<0||append(dst,cap,used,",\"description\":")<0||json_string(dst,cap,used,(const char*)desc)<0||append(dst,cap,used,"}")<0){sqlite3_finalize(st);return -1;}
            first=0;
        }
    }
    sqlite3_finalize(st);return append(dst,cap,used,"]");
}
static int get_active(pdm_monitored_process_t *rows,int cap)
{
    int n=pdm_db_get_monitored_processes(rows,cap);
    return n;
}
static int is_active(pid_t pid,const pdm_monitored_process_t *rows,int n)
{
    int i; for(i=0;i<n;i++) if(rows[i].pid==pid && rows[i].monitoring_enabled) return 1;
    return 0;
}
/* Read-only footprint view. Uses the existing process inventory sample to
 * avoid introducing dashboard-specific sampling or extra instrumentation. */
extern int pdm_lookup_process(pid_t pid, struct pdm_process_info *out);
static int footprint_handler(struct mg_connection *c, void *ud)
{
    if (auth_require_session(c))
        return 1;
    if (auth_require_method(c, "GET"))
        return 1;
    struct pdm_process_info info;
    FILE *fp;
    char line[256];
    long rss_kb = -1;
    int threads = -1;
    int found = 0;
    int cpu_valid = 0;
    (void)ud;

    fp = fopen("/proc/self/status", "r");
    if (fp) {
        while (fgets(line, sizeof(line), fp)) {
            if (sscanf(line, "VmRSS: %ld kB", &rss_kb) == 1)
                continue;
            if (sscanf(line, "Threads: %d", &threads) == 1)
                continue;
            if (rss_kb >= 0 && threads >= 0)
                break;
        }
        fclose(fp);
    }
    memset(&info, 0, sizeof(info));
    if (pdm_lookup_process(getpid(), &info) == 0)
        found = 1;
    cpu_valid = found;

    char body[512];
    int n = snprintf(body, sizeof(body),
        "{\"available\":%s,\"pid\":%d,\"cpu_valid\":%s,"
        "\"cpu_percent\":%.2f,\"rss_kb\":%ld,\"thread_count\":%d}",
        (rss_kb >= 0 && threads >= 0) ? "true" : "false",
        (int)getpid(), cpu_valid ? "true" : "false",
        found ? info.cpu_percent : 0.0,
        rss_kb, threads);
    if (n < 0 || (size_t)n >= sizeof(body))
        return json_reply(c, 500, "Internal Server Error", "{\"error\":\"response_too_large\"}");
    return send_response(c, 200, "OK", "application/json; charset=utf-8", body, (size_t)n);
}

static int monitor_post(struct mg_connection *,void *);
static int monitor_delete(struct mg_connection *,void *);


typedef struct { struct pdm_process_info p; int category; } inventory_row_t;
/* Classification is metadata-based, not an executable-name allowlist.
 * systemd .service units are grouped first; other known userspace executables follow. */
static int process_category(pid_t pid)
{
    char path[96], line[1024];
    FILE *f;
    int category=1;
    snprintf(path,sizeof(path),"/proc/%d/cgroup",(int)pid);
    f=fopen(path,"r");
    if(!f)return -1;
    while(fgets(line,sizeof(line),f)){
        char *unit=strstr(line,".service");
        if(unit){category=0;break;}
    }
    fclose(f);
    return category;
}
static int row_compare(const void *a,const void *b)
{
    const inventory_row_t *x=a,*y=b;
    if(x->category!=y->category)return x->category-y->category;
    if(x->p.cpu_percent!=y->p.cpu_percent)return x->p.cpu_percent<y->p.cpu_percent?1:-1;
    if(x->p.pid!=y->p.pid)return x->p.pid<y->p.pid?-1:1;
    return 0;
}
static int row_compare_rss(const void *a,const void *b)
{
    const inventory_row_t *x=a,*y=b;
    if(x->category!=y->category)return x->category-y->category;
    if(x->p.rss_kb!=y->p.rss_kb)return x->p.rss_kb<y->p.rss_kb?1:-1;
    if(x->p.pid!=y->p.pid)return x->p.pid<y->p.pid?-1:1;
    return 0;
}
static int contains_ci(const char *hay,const char *needle)
{
    size_t n=strlen(needle); const char *p;
    if(!n)return 1;
    for(p=hay;*p;p++)if(strncasecmp(p,needle,n)==0)return 1;
    return 0;
}
static int inventory_handler(struct mg_connection *c,void *ud)
{
    if (auth_require_session(c))
        return 1;
    if (auth_require_method(c, "GET"))
        return 1;
    const struct mg_request_info *ri=mg_get_request_info(c);
    struct pdm_process_info *ps=calloc(PDM_MAX_PROCESSES,sizeof(*ps));
    pdm_monitored_process_t *active=calloc(PDM_MAX_PROCESSES,sizeof(*active));
    inventory_row_t *rows=calloc(PDM_MAX_PROCESSES,sizeof(*rows));
    char *out=malloc(PDM_API_JSON_MAX), search[256]="", sort[16]="cpu", num[32];
    size_t used=0; int n,an,i,count=0,page=1,page_size=15,total,start; (void)ud;
    if(!ps||!active||!rows||!out)goto oom;
    if(ri&&ri->query_string){
        if(mg_get_var(ri->query_string,strlen(ri->query_string),"search",search,sizeof(search))<0)search[0]='\0';
        if(mg_get_var(ri->query_string,strlen(ri->query_string),"sort",sort,sizeof(sort))<0)strcpy(sort,"cpu");
        if(mg_get_var(ri->query_string,strlen(ri->query_string),"page",num,sizeof(num))==0)page=atoi(num);
    }
    if(page<1)page=1;
    n=pdm_copy_process_inventory(ps,PDM_MAX_PROCESSES); an=get_active(active,PDM_MAX_PROCESSES);
    if(n<0||an<0)goto failed;
    for(i=0;i<n;i++){
        int cat;
        if(!ps[i].exe_path[0]||strcmp(ps[i].exe_path,"unknown")==0)continue;
        cat=process_category(ps[i].pid); if(cat<0)continue;
        if(!contains_ci(ps[i].name,search)&&!contains_ci(ps[i].exe_path,search)){
            char pidbuf[24];snprintf(pidbuf,sizeof(pidbuf),"%d",(int)ps[i].pid);
            if(!contains_ci(pidbuf,search))continue;
        }
        rows[count].p=ps[i];rows[count].category=cat;count++;
    }
    if(strcmp(sort,"rss")==0)qsort(rows,(size_t)count,sizeof(*rows),row_compare_rss);
    else qsort(rows,(size_t)count,sizeof(*rows),row_compare);
    total=count;start=(page-1)*page_size;if(start>total)start=total;
    if(append(out,PDM_API_JSON_MAX,&used,"{\"page\":%d,\"page_size\":%d,\"total\":%d,\"sort\":\"%s\",\"processes\":[",page,page_size,total,strcmp(sort,"rss")==0?"rss":"cpu")<0)goto overflow;
    for(i=start;i<total&&i<start+page_size;i++){
        struct pdm_process_info *pinfo=&rows[i].p;
        if(i>start&&append(out,PDM_API_JSON_MAX,&used,",")<0)goto overflow;
        if(append(out,PDM_API_JSON_MAX,&used,"{\"pid\":%d,\"name\":",pinfo->pid)<0||
           json_string(out,PDM_API_JSON_MAX,&used,pinfo->name)<0||
           append(out,PDM_API_JSON_MAX,&used,",\"exe_path\":")<0||
           json_string(out,PDM_API_JSON_MAX,&used,pinfo->exe_path)<0||
           append(out,PDM_API_JSON_MAX,&used,",\"rss_kb\":%ld,\"thread_count\":%d,\"cpu_percent\":%.2f,\"category\":\"%s\",\"monitoring\":%s}",
             pinfo->rss_kb,pinfo->thread_count,pinfo->cpu_percent,rows[i].category==0?"application_service":"other_userspace",
             is_active(pinfo->pid,active,an)?"true":"false")<0)goto overflow;
    }
    if(append(out,PDM_API_JSON_MAX,&used,"]}")<0)goto overflow;
    send_response(c,200,"OK","application/json; charset=utf-8",out,used);
    free(ps);free(active);free(rows);free(out);return 1;
oom:
    free(ps);free(active);free(rows);free(out);return json_reply(c,500,"Internal Server Error","{\"error\":\"out_of_memory\"}");
failed:
    free(ps);free(active);free(rows);free(out);return json_reply(c,500,"Internal Server Error","{\"error\":\"inventory_unavailable\"}");
overflow:
    free(ps);free(active);free(rows);free(out);return json_reply(c,500,"Internal Server Error","{\"error\":\"response_too_large\"}");
}
/* Runtime metadata and live provider/capability state for SDK Information. */
static int sdk_info_handler(struct mg_connection *c, void *ud)
{
    if (auth_require_session(c))
        return 1;
    if (auth_require_method(c, "GET"))
        return 1;
    struct utsname u;
    pdm_provider_status_t providers[32];
    pdm_capability_info_t caps[16];
    size_t pn, cn, i, used=0;
    uint64_t bitmap;
    int active_count=0, available_count=0;
    char *out=calloc(1,65536);
    (void)ud;
    if(!out) return json_reply(c,500,"Internal Server Error","{\"error\":\"out_of_memory\"}");
    if(uname(&u)!=0){free(out);return json_reply(c,500,"Internal Server Error","{\"error\":\"uname_unavailable\"}");}
    pn=pdm_provider_resolver_get_status(providers,sizeof(providers)/sizeof(providers[0]));
    if(pn>sizeof(providers)/sizeof(providers[0])) pn=sizeof(providers)/sizeof(providers[0]);
    cn=pdm_capability_manager_get_capability_info(caps,sizeof(caps)/sizeof(caps[0]));
    if(cn>sizeof(caps)/sizeof(caps[0])) cn=sizeof(caps)/sizeof(caps[0]);
    bitmap=pdm_capability_manager_get_capabilities();
    for(i=0;i<pn;i++) if(providers[i].active) active_count++;
    for(i=0;i<cn;i++) if((bitmap&caps[i].mask)==caps[i].mask) available_count++;
    if(append(out,65536,&used,"{\"version\":\"1.0\",\"pid\":%ld,\"kernel\":",(long)getpid())<0) goto bad;
    if(json_string(out,65536,&used,u.sysname)<0 || append(out,65536,&used,",\"kernel_release\":")<0 ||
       json_string(out,65536,&used,u.release)<0 || append(out,65536,&used,",\"machine\":")<0 ||
       json_string(out,65536,&used,u.machine)<0 || append(out,65536,&used,
       ",\"runtime_status\":\"%s\",\"http_interface\":\"connected\",\"evidence_providers\":{\"active_count\":%d,\"total\":%zu,\"providers\":[",
       pdm_provider_resolver_is_started()?"running":"not_started",active_count,pdm_provider_resolver_get_status(NULL,0))<0) goto bad;
    for(i=0;i<pn;i++){
      if(i&&append(out,65536,&used,",")<0)goto bad;
      if(append(out,65536,&used,"{\"name\":")<0||json_string(out,65536,&used,providers[i].name)<0||
         append(out,65536,&used,",\"evidence\":")<0||json_string(out,65536,&used,providers[i].evidence)<0||
         append(out,65536,&used,",\"status\":")<0||json_string(out,65536,&used,providers[i].status)<0||
         append(out,65536,&used,",\"selected\":%s,\"active\":%s}",providers[i].selected?"true":"false",providers[i].active?"true":"false")<0)goto bad;
    }
    if(append(out,65536,&used,"]},\"kernel_capabilities\":{\"available_count\":%d,\"total\":%zu,\"capabilities\":[",available_count,cn)<0)goto bad;
    for(i=0;i<cn;i++){
      if(i&&append(out,65536,&used,",")<0)goto bad;
      if(append(out,65536,&used,"{\"name\":")<0||json_string(out,65536,&used,caps[i].name)<0||
         append(out,65536,&used,",\"available\":%s}",(bitmap&caps[i].mask)==caps[i].mask?"true":"false")<0)goto bad;
    }
    if(append(out,65536,&used,"]}}")<0)goto bad;
    send_response(c,200,"OK","application/json; charset=utf-8",out,used);free(out);return 1;
bad:
    free(out);return json_reply(c,500,"Internal Server Error","{\"error\":\"sdk_info_response_error\"}");
}

static const char *temporal_relationship_name(enum pdm_temporal_relationship rel)
{
    switch (rel) {
    case PDM_TEMPORAL_INITIAL: return "INITIAL";
    case PDM_TEMPORAL_CONTINUITY: return "CONTINUITY";
    case PDM_TEMPORAL_EXPANSION: return "EXPANSION";
    case PDM_TEMPORAL_CONTRACTION: return "CONTRACTION";
    case PDM_TEMPORAL_UNRELATED: return "UNRELATED";
    default: return "UNKNOWN";
    }
}

/*
 * Returns the newest bounded history slice, presented chronologically.
 * INITIAL is relative to this returned slice, not necessarily first-ever.
 */
static int temporal_graph_handler(struct mg_connection *c, void *ud)
{
    if (auth_require_session(c))
        return 1;
    if (auth_require_method(c, "GET"))
        return 1;
    struct pdm_pattern_observation *observations = NULL;
    struct pdm_temporal_graph graph = {0};
    char *out = NULL;
    size_t used = 0, i;
    int n;
    (void)ud;

    observations = calloc(PDM_TEMPORAL_GRAPH_MAX_OBSERVATIONS,
                          sizeof(*observations));
    out = malloc(PDM_TEMPORAL_GRAPH_JSON_MAX);
    if (!observations || !out) goto oom;

    n = pdm_db_get_pattern_observations(
        observations, PDM_TEMPORAL_GRAPH_MAX_OBSERVATIONS);
    if (n < 0) goto storage_error;

    if (pdm_temporal_graph_assemble(observations, (size_t)n, &graph) != 0)
        goto graph_error;

    if (append(out, PDM_TEMPORAL_GRAPH_JSON_MAX, &used,
               "{\"window_limit\":%u,\"returned\":%zu,\"nodes\":[",
               PDM_TEMPORAL_GRAPH_MAX_OBSERVATIONS, graph.node_count) < 0)
        goto overflow;

    for (i = 0; i < graph.node_count; ++i) {
        const struct pdm_temporal_graph_node *node = &graph.nodes[i];
        if (i && append(out, PDM_TEMPORAL_GRAPH_JSON_MAX, &used, ",") < 0)
            goto overflow;
        pdm_interpretation_record_t interpretation;
        int interpretation_rc = pdm_db_get_interpretation(
            node->observation.id, &interpretation);
        if (interpretation_rc < 0)
            goto interpretation_error;
        if (interpretation_rc == 1)
            memset(&interpretation, 0, sizeof(interpretation));

        if (append(out, PDM_TEMPORAL_GRAPH_JSON_MAX, &used,
                   "{\"observation_id\":%" PRId64
                   ",\"timestamp\":%" PRIu64
                   ",\"pattern_strength\":%.17g,\"signals\":",
                   node->observation.id, node->observation.pattern_ts,
                   node->observation.pattern_weight) < 0 ||
            json_string(out, PDM_TEMPORAL_GRAPH_JSON_MAX, &used,
                        node->observation.signals_identified) < 0 ||
            append(out, PDM_TEMPORAL_GRAPH_JSON_MAX, &used,
                   ",\"signal_provenance\":") < 0 ||
            json_string(out, PDM_TEMPORAL_GRAPH_JSON_MAX, &used,
                        node->observation.signal_provenance) < 0 ||
            append(out, PDM_TEMPORAL_GRAPH_JSON_MAX, &used,
                   ",\"pattern_description\":") < 0 ||
            json_string(out, PDM_TEMPORAL_GRAPH_JSON_MAX, &used,
                        interpretation.interpretation) < 0 ||
            append(out, PDM_TEMPORAL_GRAPH_JSON_MAX, &used,
                   ",\"health_enrichment\":") < 0 ||
            json_string(out, PDM_TEMPORAL_GRAPH_JSON_MAX, &used,
                        interpretation.health_dimension) < 0 ||
            append(out, PDM_TEMPORAL_GRAPH_JSON_MAX, &used,
                   ",\"linux_relevance\":") < 0 ||
            json_string(out, PDM_TEMPORAL_GRAPH_JSON_MAX, &used,
                        interpretation.mset_dimension) < 0 ||
            append(out, PDM_TEMPORAL_GRAPH_JSON_MAX, &used,
                   ",\"linux_relevance_descriptions\":") < 0 ||
            append_mset_descriptions(out,PDM_TEMPORAL_GRAPH_JSON_MAX,&used,
                        interpretation.mset_dimension) < 0 ||
            append(out, PDM_TEMPORAL_GRAPH_JSON_MAX, &used,
                   ",\"canonical_identity\":") < 0 ||
            json_string(out, PDM_TEMPORAL_GRAPH_JSON_MAX, &used,
                        node->canonical_identity) < 0 ||
            append(out, PDM_TEMPORAL_GRAPH_JSON_MAX, &used,
                   ",\"relationship\":\"%s\",\"previous_observation_id\":%" PRId64 "}",
                   temporal_relationship_name(node->relationship),
                   node->previous_observation_id) < 0)
            goto overflow;
    }

    if (append(out, PDM_TEMPORAL_GRAPH_JSON_MAX, &used, "],\"edges\":[") < 0)
        goto overflow;
    for (i = 0; i < graph.link_count; ++i) {
        const struct pdm_temporal_graph_link *link = &graph.links[i];
        if (i && append(out, PDM_TEMPORAL_GRAPH_JSON_MAX, &used, ",") < 0)
            goto overflow;
        if (append(out, PDM_TEMPORAL_GRAPH_JSON_MAX, &used,
                   "{\"from\":%" PRId64 ",\"to\":%" PRId64
                   ",\"relationship\":\"%s\"}",
                   link->from_observation_id, link->to_observation_id,
                   temporal_relationship_name(link->relationship)) < 0)
            goto overflow;
    }
    if (append(out, PDM_TEMPORAL_GRAPH_JSON_MAX, &used, "]}") < 0)
        goto overflow;

    send_response(c, 200, "OK", "application/json; charset=utf-8", out, used);
    pdm_temporal_graph_free(&graph);
    free(observations);
    free(out);
    return 1;

oom:
    free(observations);
    free(out);
    return json_reply(c, 500, "Internal Server Error",
                      "{\"error\":\"out_of_memory\"}");
interpretation_error:
    pdm_temporal_graph_free(&graph);
    free(observations);
    free(out);
    return json_reply(c, 500, "Internal Server Error",
                      "{\"error\":\"interpretation_unavailable\"}");
storage_error:
    free(observations);
    free(out);
    return json_reply(c, 500, "Internal Server Error",
                      "{\"error\":\"pattern_history_unavailable\"}");
graph_error:
    pdm_temporal_graph_free(&graph);
    free(observations);
    free(out);
    return json_reply(c, 500, "Internal Server Error",
                      "{\"error\":\"temporal_graph_assembly_failed\"}");
overflow:
    pdm_temporal_graph_free(&graph);
    free(observations);
    free(out);
    return json_reply(c, 500, "Internal Server Error",
                      "{\"error\":\"temporal_graph_response_too_large\"}");
}

static int monitored_handler(struct mg_connection *c,void *ud)
{
    if (auth_require_session(c))
        return 1;
    const struct mg_request_info *request=mg_get_request_info(c);
    if (!request || !request->request_method)
        return json_reply(c, 400, "Bad Request", "{\"error\":\"bad_request\"}");
    if (strcmp(request->request_method, "POST") == 0)
        return monitor_post(c, ud);
    if (strcmp(request->request_method, "DELETE") == 0)
        return monitor_delete(c, ud);
    if (strcmp(request->request_method, "GET") != 0)
        return auth_require_method(c, "GET");
    pdm_monitored_process_t *rows=calloc(PDM_MAX_PROCESSES,sizeof(*rows));
    char *out=malloc(PDM_API_JSON_MAX);size_t used=0;int n,i,w=0;(void)ud;
    if(!rows||!out){free(rows);free(out);return json_reply(c,500,"Internal Server Error","{\"error\":\"out_of_memory\"}");}
    n=get_active(rows,PDM_MAX_PROCESSES);
    if(n<0){free(rows);free(out);return json_reply(c,500,"Internal Server Error","{\"error\":\"storage_unavailable\"}");}
    if(append(out,PDM_API_JSON_MAX,&used,"{\"processes\":[")<0)goto fail;
    for(i=0;i<n;i++){
        if(!rows[i].monitoring_enabled)continue;
        if(w++ && append(out,PDM_API_JSON_MAX,&used,",")<0)goto fail;
        if(append(out,PDM_API_JSON_MAX,&used,"{\"pid\":%d,\"name\":",rows[i].pid)<0||
           json_string(out,PDM_API_JSON_MAX,&used,rows[i].process_name)<0||
           append(out,PDM_API_JSON_MAX,&used,",\"exe_path\":")<0||
           json_string(out,PDM_API_JSON_MAX,&used,rows[i].exe_path)<0||
           append(out,PDM_API_JSON_MAX,&used,",\"monitor_level\":%d}",rows[i].monitor_level)<0)goto fail;
    }
    if(append(out,PDM_API_JSON_MAX,&used,"]}")<0)goto fail;
    send_response(c,200,"OK","application/json; charset=utf-8",out,used);free(rows);free(out);return 1;
fail:
    free(rows);free(out);return json_reply(c,500,"Internal Server Error","{\"error\":\"response_too_large\"}");
}
/* V1 deliberately accepts exactly one PID per request. */
static int read_pid_body(struct mg_connection *c,pid_t *pid)
{
    const struct mg_request_info *ri=mg_get_request_info(c);
    char body[PDM_API_BODY_MAX+1]; long long remain; size_t off=0;
    char *p,*end; long value;
    if(!ri||ri->content_length<=0||ri->content_length>PDM_API_BODY_MAX)return -1;
    remain=ri->content_length;
    while(remain>0){
        int r=mg_read(c,body+off,(size_t)remain);
        if(r<=0)return -1;off+=(size_t)r;remain-=r;
    }
    body[off]='\0';
    p=strstr(body,"\"pids\"");
    if(!p)return -1;
    p=strchr(p,':');if(!p)return -1;p++;
    while(isspace((unsigned char)*p))p++;
    if(*p++!='[')return -1;
    while(isspace((unsigned char)*p))p++;
    if(!isdigit((unsigned char)*p))return -1;
    errno=0;value=strtol(p,&end,10);
    if(errno||end==p||value<=0||value>INT32_MAX)return -1;
    p=end;while(isspace((unsigned char)*p))p++;
    if(*p++!=']')return -1;
    while(isspace((unsigned char)*p))p++;
    if(*p==',')return -1; /* batch unsupported */
    *pid=(pid_t)value;return 0;
}
static int monitor_post(struct mg_connection *c,void *ud)
{
    pid_t pid;(void)ud;
    if(read_pid_body(c,&pid)<0)return json_reply(c,400,"Bad Request","{\"error\":\"expected_single_pid_array\"}");
    if(pdm_monitor_process(pid,PDM_MONITOR_LEVEL_BASIC)!=0)
        return json_reply(c,409,"Conflict","{\"error\":\"monitor_start_failed_or_process_unavailable\"}");
    return json_reply(c,200,"OK","{\"ok\":true}");
}
static int monitor_delete(struct mg_connection *c,void *ud)
{
    pid_t pid;(void)ud;
    if(read_pid_body(c,&pid)<0)return json_reply(c,400,"Bad Request","{\"error\":\"expected_single_pid_array\"}");
    if(pdm_unmonitor_process(pid)!=0)
        return json_reply(c,409,"Conflict","{\"error\":\"monitor_stop_failed\"}");
    return json_reply(c,200,"OK","{\"ok\":true}");
}

/* Pattern-associated evidence export. Provenance entries use SIGNAL:[source_id].
 * Numeric source IDs are treated as participating PIDs, matching V1 identity. */
struct csvbuf { char *p; size_t n, cap; };
static int csv_add(struct csvbuf *b,const char *s,size_t n){
    if(n > SIZE_MAX-b->n-1) return -1;
    size_t need=b->n+n+1;
    if(need>b->cap){size_t c=b->cap?b->cap:8192;while(c<need){if(c>SIZE_MAX/2)return -1;c*=2;}char*q=realloc(b->p,c);if(!q)return -1;b->p=q;b->cap=c;}
    memcpy(b->p+b->n,s,n);b->n+=n;b->p[b->n]=0;return 0;
}
static int csv_text(struct csvbuf*b,const char*s){
    if(csv_add(b,"\"",1)<0)return -1;
    for(const char*p=s?s:"";*p;p++){if(*p=='"'&&csv_add(b,"\"",1)<0)return -1;if(csv_add(b,p,1)<0)return -1;}
    return csv_add(b,"\"",1);
}
static int csv_cell(struct csvbuf*b,sqlite3_stmt*st,int col){
    int t=sqlite3_column_type(st,col);if(t==SQLITE_NULL)return 0;
    if(t==SQLITE_INTEGER)return csv_add(b,(const char*)sqlite3_column_text(st,col),(size_t)sqlite3_column_bytes(st,col));
    if(t==SQLITE_FLOAT)return csv_add(b,(const char*)sqlite3_column_text(st,col),(size_t)sqlite3_column_bytes(st,col));
    return csv_text(b,(const char*)sqlite3_column_text(st,col));
}
static int evidence_export_handler(struct mg_connection*c,void*ud){
    if (auth_require_session(c))
        return 1;
    if (auth_require_method(c, "GET"))
        return 1;
    const struct mg_request_info *ri=mg_get_request_info(c); const char *u; long long oid=0; char *end=NULL;
    sqlite3_stmt *st=NULL; struct csvbuf out={0}; sqlite3_int64 start=0,finish=0,pt=0; char *prov=NULL;
    int pids[256],np=0,rc,i; (void)ud;
    if(strcmp(ri->request_method,"GET"))return send_response(c,405,"Method Not Allowed","text/plain","Method Not Allowed\n",19);
    u=ri->local_uri?ri->local_uri:ri->request_uri;
    const char *prefix="/api/v1/pattern-observations/",*suffix="/evidence";size_t pre=strlen(prefix),suf=strlen(suffix);
    if(!u||strncmp(u,prefix,pre))return json_reply(c,404,"Not Found","{\"error\":\"not_found\"}");
    const char *idstr=u+pre;size_t rem=strlen(idstr);if(rem<=suf||strcmp(idstr+rem-suf,suffix))return json_reply(c,404,"Not Found","{\"error\":\"not_found\"}");
    char num[32];size_t nn=rem-suf;if(nn==0||nn>=sizeof(num))return json_reply(c,400,"Bad Request","{\"error\":\"invalid_observation_id\"}");memcpy(num,idstr,nn);num[nn]=0;
    errno=0;oid=strtoll(num,&end,10);if(errno||!end||*end||oid<=0)return json_reply(c,400,"Bad Request","{\"error\":\"invalid_observation_id\"}");
    if(!db)return json_reply(c,500,"Internal Server Error","{\"error\":\"database_unavailable\"}");
    rc=sqlite3_prepare_v2(db,"SELECT pattern_ts,signal_provenance,pattern_start_ts,pattern_end_ts FROM pdm_pattern WHERE id=?",-1,&st,NULL);
    if(rc!=SQLITE_OK)return json_reply(c,500,"Internal Server Error","{\"error\":\"database_error\"}");
    sqlite3_bind_int64(st,1,(sqlite3_int64)oid);rc=sqlite3_step(st);
    if(rc!=SQLITE_ROW){sqlite3_finalize(st);return json_reply(c,rc==SQLITE_DONE?404:500,rc==SQLITE_DONE?"Not Found":"Internal Server Error",rc==SQLITE_DONE?"{\"error\":\"observation_not_found\"}":"{\"error\":\"database_error\"}");}
    pt=sqlite3_column_int64(st,0);const unsigned char *pv=sqlite3_column_text(st,1);if(pv)prov=strdup((const char*)pv);start=sqlite3_column_int64(st,2);finish=sqlite3_column_int64(st,3);sqlite3_finalize(st);st=NULL;
    if(!prov)return json_reply(c,500,"Internal Server Error","{\"error\":\"missing_provenance\"}");
    /* Extract unique positive decimal IDs inside provenance brackets. */
    for(char*q=prov;*q;){if(*q++!='[')continue;char *b=q;while(*q>='0'&&*q<='9')q++;if(q>b&&*q==']'){char tmp[32];size_t z=(size_t)(q-b);if(z<sizeof(tmp)){memcpy(tmp,b,z);tmp[z]=0;char*ep;long v=strtol(tmp,&ep,10);if(*ep==0&&v>0&&v<=INT_MAX){int seen=0;for(i=0;i<np;i++)if(pids[i]==(int)v)seen=1;if(!seen&&np<256)pids[np++]=(int)v;}}}}
    free(prov);prov=NULL;
    if(csv_add(&out,"observation_id,pattern_ts,evidence_source,source_record_id,timestamp,pid,tid,node_id,source_type,event_type,state_type,flags,resource_id,resource_value,daddr,dport,network_direction,network_wait_ns,network_wait_max_ns,network_wait_event_count,latency_ns,ret_code,bytes_transferred,cpu_delay_ns,cpu_runtime_ns,cpu_delay_max_ns,cpu_delay_event_count,window_start_ts,window_end_ts,lock_wait_ns,rss_bytes,page_faults,io_wait_ns,io_wait_max_ns,io_wait_event_count,snapshot_rss_kb,snapshot_thread_count,snapshot_cpu_percent\r\n",sizeof("observation_id,pattern_ts,evidence_source,source_record_id,timestamp,pid,tid,node_id,source_type,event_type,state_type,flags,resource_id,resource_value,daddr,dport,network_direction,network_wait_ns,network_wait_max_ns,network_wait_event_count,latency_ns,ret_code,bytes_transferred,cpu_delay_ns,cpu_runtime_ns,cpu_delay_max_ns,cpu_delay_event_count,window_start_ts,window_end_ts,lock_wait_ns,rss_bytes,page_faults,io_wait_ns,io_wait_max_ns,io_wait_event_count,snapshot_rss_kb,snapshot_thread_count,snapshot_cpu_percent\r\n")-1)<0)goto fail;
    for(int pass=0;pass<2;pass++){
      const char *sql=pass?"SELECT id,ts,pid,rss_kb,thread_count,cpu_percent FROM pdm_process_resource_snapshot WHERE pid=? AND ts>=? AND ts<=? ORDER BY ts,id":"SELECT id,node_id,pid,tid,ts,source_type,event_type,state_type,flags,resource_id,resource_value,daddr,dport,network_direction,network_wait_ns,network_wait_max_ns,network_wait_event_count,latency_ns,ret_code,bytes_transferred,cpu_delay_ns,cpu_runtime_ns,cpu_delay_max_ns,cpu_delay_event_count,window_start_ts,window_end_ts,lock_wait_ns,rss_bytes,page_faults,io_wait_ns,io_wait_max_ns,io_wait_event_count FROM pdm_events WHERE pid=? AND ts>=? AND ts<=? ORDER BY ts,id";
      for(i=0;i<np;i++){
        if(sqlite3_prepare_v2(db,sql,-1,&st,NULL)!=SQLITE_OK)goto fail;
        sqlite3_bind_int(st,1,pids[i]);sqlite3_bind_int64(st,2,start);sqlite3_bind_int64(st,3,finish);
        while((rc=sqlite3_step(st))==SQLITE_ROW){
          char prefixrow[96];int pn=snprintf(prefixrow,sizeof(prefixrow),"%lld,%lld,%s,",oid,(long long)pt,pass?"RESOURCE_SNAPSHOT":"EBPF_EVENT");if(pn<0||csv_add(&out,prefixrow,(size_t)pn)<0)goto fail;
          if(csv_cell(&out,st,0)<0||csv_add(&out,",",1)<0)goto fail;
          if(pass){
            /* snapshot columns: id, ts, pid, rss_kb, thread_count, cpu_percent */
            if(csv_cell(&out,st,1)<0||csv_add(&out,",",1)<0||csv_cell(&out,st,2)<0)goto fail;
            /* Empty TID and event-only attributes through io_wait_event_count. */
            for(int k=0;k<29;k++)if(csv_add(&out,",",1)<0)goto fail;
            if(csv_cell(&out,st,3)<0||csv_add(&out,",",1)<0||csv_cell(&out,st,4)<0||csv_add(&out,",",1)<0||csv_cell(&out,st,5)<0)goto fail;
          }else{
            /* CSV common timestamp/PID/TID, followed by remaining event fields. */
            if(csv_cell(&out,st,4)<0||csv_add(&out,",",1)<0||csv_cell(&out,st,2)<0||csv_add(&out,",",1)<0||csv_cell(&out,st,3)<0||csv_add(&out,",",1)<0||csv_cell(&out,st,1)<0)goto fail;
            for(int k=5;k<=31;k++){if(csv_add(&out,",",1)<0||csv_cell(&out,st,k)<0)goto fail;}
            /* Three snapshot-only fields. */
            if(csv_add(&out,",,,",3)<0)goto fail;
          }
          if(csv_add(&out,"\r\n",2)<0)goto fail;
        }
        sqlite3_finalize(st);st=NULL;if(rc!=SQLITE_DONE)goto fail;
      }
    }
    if(!np){free(out.p);out.p=NULL;return json_reply(c,200,"OK","{\"message\":\"No participating PIDs were present in observation provenance\"}");}
    {char hdr[160];snprintf(hdr,sizeof(hdr),"Content-Disposition: attachment; filename=\"pdm-evidence-observation-%lld.csv\"\r\n",oid);
     mg_printf(c,"HTTP/1.1 200 OK\r\nContent-Type: text/csv; charset=utf-8\r\nContent-Length: %zu\r\n%sX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",out.n,hdr);if(out.n)mg_write(c,out.p,(int)out.n);}
    free(out.p);return 1;
fail:
    if(st)sqlite3_finalize(st);free(prov);free(out.p);return json_reply(c,500,"Internal Server Error","{\"error\":\"evidence_export_failed\"}");
}

static int root_handler(struct mg_connection *c, void *ud)
{
    const struct mg_request_info *ri = mg_get_request_info(c);
    const char *uri;
    size_t path_len;
    (void)ud;

    if (!ri || !ri->request_method)
        return json_reply(c, 400, "Bad Request", "{\"error\":\"bad_request\"}");

    /* CivetWeb may provide local_uri while request_uri is unavailable. */
    uri = ri->local_uri ? ri->local_uri : ri->request_uri;
    if (!uri)
        return json_reply(c, 400, "Bad Request", "{\"error\":\"bad_request\"}");

    if (strcmp(ri->request_method, "GET") != 0)
        return send_response(c, 405, "Method Not Allowed", "text/plain",
                             "Method Not Allowed\n", 19);

    path_len = strcspn(uri, "?");
    if (path_len == 1 && memcmp(uri, "/", 1) == 0)
        return serve_asset(c, "index.html", "text/html; charset=utf-8");
    if (path_len == 21 && memcmp(uri, "/assets/dashboard.css", 21) == 0)
        return serve_asset(c, "dashboard.css", "text/css; charset=utf-8");
    if (path_len == 20 && memcmp(uri, "/assets/dashboard.js", 20) == 0)
        return serve_asset(c, "dashboard.js", "application/javascript; charset=utf-8");
    if (path_len == 20 && memcmp(uri, "/assets/pdm-logo.png", 20) == 0)
        return serve_asset(c, "pdm-logo.png", "image/png");
    if (path_len == 8 && memcmp(uri, "/healthz", 8) == 0)
        return send_response(c, 200, "OK", "text/plain", "OK\n", 3);

    return send_response(c, 404, "Not Found", "text/plain", "Not Found\n", 10);
}

int pdm_web_routes_register(struct mg_context *ctx)
{
    if(!ctx)return -1;
    mg_set_request_handler(ctx,"/",root_handler,NULL);
    mg_set_request_handler(ctx,"/api/v1/auth/login",auth_login_handler,NULL);
    mg_set_request_handler(ctx,"/api/v1/auth/logout",auth_logout_handler,NULL);
    mg_set_request_handler(ctx,"/api/v1/auth/session",auth_session_handler,NULL);
    mg_set_request_handler(ctx,"/api/v1/processes",inventory_handler,NULL);
    mg_set_request_handler(ctx,"/api/v1/footprint",footprint_handler,NULL);
    mg_set_request_handler(ctx,"/api/v1/temporal-graph",temporal_graph_handler,NULL);
    mg_set_request_handler(ctx,"/api/v1/pattern-observations",evidence_export_handler,NULL);
    mg_set_request_handler(ctx,"/api/v1/sdk-info",sdk_info_handler,NULL);
    mg_set_request_handler(ctx,"/api/v1/processes/monitored",monitored_handler,NULL);
    return 0;
}
