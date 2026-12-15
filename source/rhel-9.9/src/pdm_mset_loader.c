/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <libxml/parser.h>
#include <libxml/tree.h>
#include "pdm_storage_internal.h"
#include "pdm_mset_loader.h"

#define MSET_XML_DEFAULT "pdm_linux_diagnostic_knowledge.xml"

static xmlNode *child(xmlNode *p, const char *name)
{
    for (xmlNode *n = p ? p->children : NULL; n; n = n->next)
        if (n->type == XML_ELEMENT_NODE && xmlStrEqual(n->name, BAD_CAST name)) return n;
    return NULL;
}
static char *content(xmlNode *p, const char *name)
{
    xmlNode *n = child(p, name);
    return n ? (char *)xmlNodeGetContent(n) : NULL;
}
static char *prop(xmlNode *n, const char *name)
{
    return n ? (char *)xmlGetProp(n, BAD_CAST name) : NULL;
}
static char *node_xml(xmlNode *n)
{
    if (!n) return NULL;
    xmlBufferPtr b = xmlBufferCreate();
    if (!b) return NULL;
    xmlNodeDump(b, n->doc, n, 0, 0);
    char *out = strdup((const char *)xmlBufferContent(b));
    xmlBufferFree(b);
    return out;
}

/*
 * Build a human-readable catalogue description.
 * SINGLE_SIGNAL has one co_occurrence explanation.
 * MULTI_SIGNAL may have both co_occurrence and sequence explanations;
 * retain both in description while preserving the original diagnostic XML.
 * Returned memory is owned by the caller and must be freed().
 */
static char *entry_description(xmlNode *diagnostic, const char *kind)
{
    if (!diagnostic || !kind) return NULL;

    if (strcmp(kind, "SINGLE_SIGNAL") == 0) {
        xmlChar *value = (xmlChar *)content(diagnostic, "co_occurrence");
        if (!value) return NULL;
        char *out = strdup((const char *)value);
        xmlFree(value);
        return out;
    }

    if (strcmp(kind, "MULTI_SIGNAL") == 0) {
        char *co = content(diagnostic, "co_occurrence");
        char *seq = content(diagnostic, "sequence");
        size_t needed = 1;
        if (co && *co) needed += strlen("CO_OCCURRENCE: ") + strlen(co) + 1;
        if (seq && *seq) needed += strlen("SEQUENCE: ") + strlen(seq) + 1;

        char *out = calloc(needed, 1);
        if (out) {
            if (co && *co)
                snprintf(out, needed, "CO_OCCURRENCE: %s", co);
            if (seq && *seq) {
                if (out[0]) strncat(out, "\\n", needed - strlen(out) - 1);
                strncat(out, "SEQUENCE: ", needed - strlen(out) - 1);
                strncat(out, seq, needed - strlen(out) - 1);
            }
        }
        if (co) xmlFree(co);
        if (seq) xmlFree(seq);
        return out;
    }

    return NULL;
}
static char *signals_json(xmlNode *pattern)
{
    xmlNode *signals = child(pattern, "signals");
    if (!signals) return strdup("[]");
    char buf[2048]; size_t used = 0;
    used += (size_t)snprintf(buf + used, sizeof(buf) - used, "[");
    int first = 1;
    for (xmlNode *n = signals->children; n && used < sizeof(buf) - 100; n = n->next) {
        if (n->type != XML_ELEMENT_NODE || !xmlStrEqual(n->name, BAD_CAST "signal")) continue;
        xmlChar *v = xmlNodeGetContent(n); if (!v) continue;
        used += (size_t)snprintf(buf + used, sizeof(buf) - used, "%s\"%s\"", first ? "" : ",", (char *)v);
        first = 0; xmlFree(v);
    }
    snprintf(buf + used, sizeof(buf) - used, "]");
    return strdup(buf);
}
static char *references_json(xmlNode *entry)
{
    xmlNode *refs = child(entry, "references");
    if (!refs) return strdup("[]");
    char buf[2048]; size_t used = 0; int first = 1;
    used += (size_t)snprintf(buf, sizeof(buf), "[");
    for (xmlNode *n = refs->children; n && used < sizeof(buf) - 100; n = n->next) {
        if (n->type != XML_ELEMENT_NODE || !xmlStrEqual(n->name, BAD_CAST "reference")) continue;
        char *id = prop(n, "ref_id"); if (!id) continue;
        used += (size_t)snprintf(buf + used, sizeof(buf) - used, "%s\"%s\"", first ? "" : ",", id);
        first = 0; xmlFree(id);
    }
    snprintf(buf + used, sizeof(buf) - used, "]"); return strdup(buf);
}
static int bind_text(sqlite3_stmt *st, int i, const char *s)
{ return sqlite3_bind_text(st, i, s ? s : "", -1, SQLITE_TRANSIENT); }

int pdm_mset_load(const char *xml_path)
{
    pdm_db_lock();
    if (!db) { fprintf(stderr, "M-set load requested before DB open\n"); PDM_DB_RETURN(-1) }
    if (!xml_path || !*xml_path) xml_path = MSET_XML_DEFAULT;
    xmlDocPtr doc = xmlReadFile(xml_path, NULL, XML_PARSE_NONET | XML_PARSE_NOBLANKS);
    if (!doc) { fprintf(stderr, "Unable to parse M-set XML: %s\n", xml_path); PDM_DB_RETURN(-1) }
    xmlNode *root = xmlDocGetRootElement(doc);
    if (!root || !xmlStrEqual(root->name, BAD_CAST "linux_diagnostic_knowledge_catalogue")) {
        fprintf(stderr, "Unexpected M-set XML root\n"); xmlFreeDoc(doc); PDM_DB_RETURN(-1)
    }
    char *version = prop(root, "version");
    if (!version || !*version) { fprintf(stderr, "M-set catalogue version missing\n"); if(version)xmlFree(version); xmlFreeDoc(doc); PDM_DB_RETURN(-1) }

    const char *schema = "CREATE TABLE IF NOT EXISTS pdm_mset("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, entry_id TEXT NOT NULL UNIQUE, kind TEXT NOT NULL, status TEXT,"
        "description TEXT, scope_status TEXT, measurement_semantics TEXT, match_semantics TEXT, signals_json TEXT,"
        "relationships_xml TEXT, diagnostic_relevance TEXT, limitations TEXT, references_json TEXT, catalogue_version TEXT NOT NULL);";
    char *err = NULL;
    if (sqlite3_exec(db, schema, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "M-set table create failed: %s\n", err ? err : sqlite3_errmsg(db)); sqlite3_free(err); xmlFree(version); xmlFreeDoc(doc); PDM_DB_RETURN(-1)
    }
    if (sqlite3_exec(db, "BEGIN IMMEDIATE; DELETE FROM pdm_mset;", NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "M-set refresh transaction failed: %s\n", err ? err : sqlite3_errmsg(db)); sqlite3_free(err); xmlFree(version); xmlFreeDoc(doc); PDM_DB_RETURN(-1)
    }
    const char *sql = "INSERT INTO pdm_mset(entry_id,kind,status,description,scope_status,measurement_semantics,match_semantics,signals_json,relationships_xml,diagnostic_relevance,limitations,references_json,catalogue_version) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?);";
    sqlite3_stmt *st = NULL; int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL), loaded = 0;
    if (rc != SQLITE_OK) goto fail;
    xmlNode *defs = child(root, "signal_definitions");
    for (xmlNode *n = defs ? defs->children : NULL; n; n = n->next) {
        if (n->type != XML_ELEMENT_NODE || !xmlStrEqual(n->name, BAD_CAST "signal")) continue;
        char *id=prop(n,"id"), *desc=content(n,"description"), *scope=content(n,"scope_status"), *measure=content(n,"measurement_semantics");
        sqlite3_reset(st); sqlite3_clear_bindings(st);
        bind_text(st,1,id); bind_text(st,2,"SIGNAL"); bind_text(st,3,NULL); bind_text(st,4,desc); bind_text(st,5,scope); bind_text(st,6,measure); bind_text(st,7,NULL); bind_text(st,8,NULL); bind_text(st,9,NULL); bind_text(st,10,NULL); bind_text(st,11,NULL); bind_text(st,12,NULL); bind_text(st,13,(char *)version);
        rc=sqlite3_step(st); if(rc!=SQLITE_DONE){if(id)xmlFree(id);free(desc);if(scope)xmlFree(scope);if(measure)xmlFree(measure);goto fail;}
        loaded++; if(id)xmlFree(id);free(desc);if(scope)xmlFree(scope);if(measure)xmlFree(measure);
    }
    xmlNode *entries=child(root,"entries");
    for(xmlNode *n=entries?entries->children:NULL;n;n=n->next){
        if(n->type!=XML_ELEMENT_NODE||!xmlStrEqual(n->name,BAD_CAST "entry"))continue;
        char *id=prop(n,"id"),*kind=prop(n,"kind"),*status=prop(n,"status");
        xmlNode *p=child(n,"pattern"); char *sem=content(p,"match_semantics"),*sigs=signals_json(p),*rels=node_xml(child(p,"relationships"));
        xmlNode *diagnostic_node = child(n, "diagnostic_relevance");
        char *diag=node_xml(diagnostic_node),*limits=content(n,"limitations"),*refs=references_json(n);
        /*
         * Populate description for both entry kinds:
         * - SINGLE_SIGNAL: co_occurrence explanation
         * - MULTI_SIGNAL: both relationship-specific explanations, when present
         * Preserve diagnostic_relevance XML for API relationship-aware selection.
         */
        char *desc = entry_description(diagnostic_node, (const char *)kind);

        sqlite3_reset(st);sqlite3_clear_bindings(st);
        bind_text(st,1,id);bind_text(st,2,kind);bind_text(st,3,status);bind_text(st,4,desc);bind_text(st,5,NULL);bind_text(st,6,NULL);bind_text(st,7,sem);bind_text(st,8,sigs);bind_text(st,9,rels);bind_text(st,10,diag);bind_text(st,11,limits);bind_text(st,12,refs);bind_text(st,13,(char *)version);
        rc=sqlite3_step(st);
        if(id)xmlFree(id);if(kind)xmlFree(kind);if(status)xmlFree(status);if(sem)xmlFree(sem);free(desc);free(sigs);free(rels);free(diag);if(limits)xmlFree(limits);free(refs);
        if(rc!=SQLITE_DONE)goto fail; loaded++;
    }
    sqlite3_finalize(st); st=NULL;
    if(sqlite3_exec(db,"COMMIT;",NULL,NULL,&err)!=SQLITE_OK)goto fail;
    fprintf(stderr, "Loaded %d M-set rows (catalogue version %s)\n",loaded,(char *)version);
    xmlFree(version);xmlFreeDoc(doc);PDM_DB_RETURN(loaded)
fail:
    fprintf(stderr, "M-set loading failed: %s\n", sqlite3_errmsg(db));
    if(st)sqlite3_finalize(st); sqlite3_exec(db,"ROLLBACK;",NULL,NULL,NULL);
    xmlFree(version);xmlFreeDoc(doc);PDM_DB_RETURN(-1)
}
