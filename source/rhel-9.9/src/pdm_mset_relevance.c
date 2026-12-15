/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Phase 6: diagnostic M-set relevance enrichment.
 * Group-aware normalization. Co-occurrence matches within a group.
 * Ordered sequence matches consecutive singleton groups only: we do not
 * manufacture event ordering inside a co-occurrence group.
 */
#include <sqlite3.h>
#include <libxml/parser.h>
#include <libxml/tree.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include "pdm_storage_internal.h"
#include "pdm_mset_relevance.h"
#include "pdm_log.h"

#define NG 256
#define NS 64
#define NC 512
#define NR 8
#define SZ 32768
typedef struct { char s[NS][64]; int n; } group_t;
typedef struct { group_t g[NG]; int n; } pattern_t;
typedef struct { char id[64],type[24],s[NR][64],explanation[4096]; int n; } cand_t;

static void strip(char *s){size_t n=strlen(s);while(n&&(s[n-1]==' '||s[n-1]=='\n'||s[n-1]=='\r'||s[n-1]=='\t'))s[--n]=0;while(*s==' '||*s=='\t')memmove(s,s+1,strlen(s));}
static int add(group_t *g,const char *s){if(!s||!*s||strlen(s)>=64)return -1;for(int i=0;i<g->n;i++)if(!strcmp(g->s[i],s))return 0;if(g->n==NS)return -1;strcpy(g->s[g->n++],s);return 0;}
static int contains(group_t *g,const char *s){for(int i=0;i<g->n;i++)if(!strcmp(g->s[i],s))return 1;return 0;}

/* Return the sole distinct signal type represented by parsed pattern groups.
 * Repeated occurrences, groups, and PID-attributed instances do not add
 * signal-type diversity. A second distinct signal type makes this ineligible.
 */
static int parse_pattern_single_signal(const pattern_t *p, char out[64])
{
    int seen = 0;
    if (!p || p->n <= 0) return 0;
    out[0] = '\0';
    for (int g = 0; g < p->n; ++g) {
        for (int i = 0; i < p->g[g].n; ++i) {
            const char *signal = p->g[g].s[i];
            if (!signal || !*signal || strlen(signal) >= 64) return 0;
            if (!seen) {
                strcpy(out, signal);
                seen = 1;
            } else if (strcmp(out, signal)) {
                return 0;
            }
        }
    }
    return seen;
}

/*
 * Identify whether the pattern represents exactly one distinct signal type.
 * Multiple instances (including instances attributed to different PIDs) may
 * appear in signals_identified. Instance state and multiplicity do not change
 * the SINGLE_SIGNAL eligibility decision.
 *
 * Accepted representation: one or more SIGNAL:STATE tokens separated by
 * comma, semicolon, pipe, whitespace, or enclosing []/{} characters. Reject
 * malformed tokens and mixed signal types rather than guessing.
 */
static int parse_singleton_identity(const char *raw, char out[64])
{
    if (!raw || !*raw) return 0;
    size_t n = strlen(raw);
    if (n >= 4096) return 0;
    char buf[4096];
    memcpy(buf, raw, n + 1);

    char *save = NULL;
    int tokens = 0;
    char *token = strtok_r(buf, ",;| \t\r\n[]{}", &save);
    while (token) {
        char *colon = strchr(token, ':');
        if (!colon || colon == token || !colon[1] || strchr(colon + 1, ':'))
            return 0;
        *colon = '\0';
        for (const unsigned char *p = (const unsigned char *)token; *p; ++p)
            if (!(isupper(*p) || isdigit(*p) || *p == '_')) return 0;
        for (const unsigned char *p = (const unsigned char *)(colon + 1); *p; ++p)
            if (!(isupper(*p) || isdigit(*p) || *p == '_')) return 0;
        if (strlen(token) >= 64) return 0;
        if (!tokens) {
            strcpy(out, token);
        } else if (strcmp(out, token)) {
            /* More than one distinct signal type: not SINGLE_SIGNAL. */
            return 0;
        }
        ++tokens;
        token = strtok_r(NULL, ",;| \t\r\n[]{}", &save);
    }
    return tokens > 0;
}

static int parse_seq(const char *s,pattern_t *p){
 if(!s||!*s)return 1;
 while(*s){if(*s!='['||p->n==NG)return -1;const char *e=strchr(s,']');if(!e)return -1;
 size_t n=e-s-1;if(!n||n>2047)return -1;char b[2048];memcpy(b,s+1,n);b[n]=0;
 char *save=NULL;group_t *g=&p->g[p->n];memset(g,0,sizeof(*g));
 for(char *t=strtok_r(b,",",&save);t;t=strtok_r(NULL,",",&save)){strip(t);if(add(g,t))return -1;}
 if(!g->n)return -1;p->n++;s=e+1;if(!*s)break;if(*s++!='>'||!*s)return -1;
 }return 0;
}
static int parse_cooc(const char *s,pattern_t *p){
 if(!s||!*s)return -1;char *b=strdup(s),*saveg=NULL;if(!b)return -1;
 for(char *v=strtok_r(b,";",&saveg);v;v=strtok_r(NULL,";",&saveg)){
  if(p->n==NG){free(b);return -1;}group_t *g=&p->g[p->n];char *savet=NULL;
  for(char *t=strtok_r(v,",",&savet);t;t=strtok_r(NULL,",",&savet)){strip(t);if(add(g,t)){free(b);return -1;}}
  if(g->n)p->n++;
 }free(b);return p->n?0:-1;
}
/* Extract the relationship-specific explanation from stored diagnostic XML. */
static void resolve_explanation(const char *xml, const char *relationship, char *out, size_t cap)
{
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!xml || !*xml || !relationship) return;
    const char *wanted = (!strcmp(relationship, "SINGLE_SIGNAL") ||
                          !strcmp(relationship, "CO_OCCURRENCE"))
                         ? "co_occurrence" :
                         (!strcmp(relationship, "SEQUENCE") ? "sequence" : NULL);
    if (!wanted) return;
    xmlDocPtr doc = xmlReadMemory(xml, (int)strlen(xml), "diagnostic_relevance.xml", NULL,
                                  XML_PARSE_NONET | XML_PARSE_NOBLANKS);
    if (!doc) return;
    xmlNode *root = xmlDocGetRootElement(doc);
    /* Locate the requested element anywhere below diagnostic_relevance. */
    xmlNode *stack[128]; int top = 0;
    if (root) stack[top++] = root;
    while (top > 0) {
        xmlNode *node = stack[--top];
        if (node->type == XML_ELEMENT_NODE && xmlStrEqual(node->name, BAD_CAST wanted)) {
            xmlChar *text = xmlNodeGetContent(node);
            if (text) {
                snprintf(out, cap, "%s", (const char *)text);
                strip(out);
                xmlFree(text);
            }
            break;
        }
        for (xmlNode *ch = node->children; ch && top < 128; ch = ch->next)
            if (ch->type == XML_ELEMENT_NODE) stack[top++] = ch;
    }
    xmlFreeDoc(doc);
}

static int load(cand_t *a,int *n){
 sqlite3_stmt *st=NULL;*n=0;
 if(sqlite3_prepare_v2(db,"SELECT entry_id,kind,match_semantics,relationships_xml,signals_json,diagnostic_relevance FROM pdm_mset ORDER BY entry_id",-1,&st,NULL)!=SQLITE_OK)return -1;
 int rc;
 while((rc=sqlite3_step(st))==SQLITE_ROW){
  const char *id=(const char*)sqlite3_column_text(st,0),*kind=(const char*)sqlite3_column_text(st,1),*sem=(const char*)sqlite3_column_text(st,2),*rx=(const char*)sqlite3_column_text(st,3),*sj=(const char*)sqlite3_column_text(st,4),*diag=(const char*)sqlite3_column_text(st,5);
  if(!id||!kind||!sem||strcmp(sem,"CONTAINS")||*n>=NC)continue;
  if(!strcmp(kind,"SINGLE_SIGNAL")){
   if(!sj)continue;const char *q=strchr(sj,'"');if(!q)continue;const char *e=strchr(q+1,'"');if(!e||e-q-1>=64)continue;
   cand_t *c=&a[(*n)++];memset(c,0,sizeof(*c));snprintf(c->id,64,"%s",id);strcpy(c->type,"SINGLE_SIGNAL");memcpy(c->s[0],q+1,e-q-1);c->n=1;resolve_explanation(diag,"SINGLE_SIGNAL",c->explanation,sizeof(c->explanation));continue;
  }
  if(!rx)continue;xmlDocPtr doc=xmlReadMemory(rx,(int)strlen(rx),"relationship.xml",NULL,XML_PARSE_NONET|XML_PARSE_NOBLANKS);if(!doc)continue;
  xmlNode *root=xmlDocGetRootElement(doc);
  for(xmlNode *r=root?root->children:NULL;r&&*n<NC;r=r->next){
   if(r->type!=XML_ELEMENT_NODE||!xmlStrEqual(r->name,BAD_CAST"relationship"))continue;
   xmlChar *ty=xmlGetProp(r,BAD_CAST"type");if(!ty)continue;
   if(strcmp((char*)ty,"CO_OCCURRENCE")&&strcmp((char*)ty,"SEQUENCE")){xmlFree(ty);continue;}
   cand_t c;memset(&c,0,sizeof(c));snprintf(c.id,64,"%s",id);snprintf(c.type,24,"%s",(char*)ty);xmlFree(ty);
   for(xmlNode *x=r->children;x;x=x->next)if(x->type==XML_ELEMENT_NODE&&xmlStrEqual(x->name,BAD_CAST"signal")){
    xmlChar *v=xmlNodeGetContent(x);if(!v)continue;char *vs=(char*)v;strip(vs);
    if(c.n<NR&&strlen(vs)<64)snprintf(c.s[c.n++],64,"%s",vs);xmlFree(v);
   }
   if(c.n){resolve_explanation(diag,c.type,c.explanation,sizeof(c.explanation));a[(*n)++]=c;}
  }xmlFreeDoc(doc);
 }
 sqlite3_finalize(st);return rc==SQLITE_DONE?0:-1;
}
static int put(char *b,size_t cap,size_t *off,const char *s){int n=snprintf(b+*off,cap-*off,"%s",s);if(n<0||(size_t)n>=cap-*off)return -1;*off+=(size_t)n;return 0;}
static int jstr(char *b,size_t cap,size_t *off,const char *s){
 if(put(b,cap,off,"\""))return -1;
 for(const unsigned char *p=(const unsigned char *)(s?s:"");*p;p++){
  char x[7]={0};
  if(*p=='"'||*p=='\\'){x[0]='\\';x[1]=(char)*p;}
  else if(*p=='\n'){x[0]='\\';x[1]='n';}
  else if(*p=='\r'){x[0]='\\';x[1]='r';}
  else if(*p=='\t'){x[0]='\\';x[1]='t';}
  else if(*p<0x20){snprintf(x,sizeof(x),"\\u%04x",*p);}
  else x[0]=(char)*p;
  if(put(b,cap,off,x))return -1;
 }
 return put(b,cap,off,"\"");
}
static int emit(char *json,size_t cap,size_t *off,int *count,cand_t *c,const char *type){
 if(*count&&put(json,cap,off,","))return -1;
 if(put(json,cap,off,"{\"entry_id\":")||jstr(json,cap,off,c->id)||put(json,cap,off,",\"relationship_type\":")||jstr(json,cap,off,type)||put(json,cap,off,",\"explanation\":")||jstr(json,cap,off,c->explanation)||put(json,cap,off,"}"))return -1;
 (*count)++;return 0;
}
int pdm_mset_relevance_process(int64_t pid){
    pdm_db_lock();
 sqlite3_stmt *st=NULL;pattern_t p={0};cand_t c[NC];int nc=0,rc;char *sigid=NULL,*seq=NULL,*co=NULL;char json[SZ];size_t off=0;int matches=0;
 char singleton[64] = {0};
 if(!db||pid<=0)PDM_DB_RETURN(-1)
 if(sqlite3_prepare_v2(db,"SELECT signals_identified,sequence,cooccurrence FROM pdm_pattern WHERE id=?",-1,&st,NULL)!=SQLITE_OK)PDM_DB_RETURN(-1)
 sqlite3_bind_int64(st,1,pid);rc=sqlite3_step(st);if(rc!=SQLITE_ROW){sqlite3_finalize(st);PDM_DB_RETURN(-1)}
 const unsigned char *si=sqlite3_column_text(st,0),*q=sqlite3_column_text(st,1),*v=sqlite3_column_text(st,2);
 if(si)sigid=strdup((char*)si);if(q)seq=strdup((char*)q);if(v)co=strdup((char*)v);
 sqlite3_finalize(st);st=NULL;

 int parsed=(seq&&*seq)?parse_seq(seq,&p):1;
 if(parsed==1&&co&&*co)parsed=parse_cooc(co,&p);
 if(parsed<0)goto fail;

 /* Singleton eligibility is based on distinct signal types across the
  * entire parsed observation, not whether relationship fields exist.
  * Thus repeated same-signal sequence groups / PID instances remain eligible.
  */
 int pattern_singleton = parse_pattern_single_signal(&p, singleton);
 if (!pattern_singleton) {
   singleton[0] = '\0';
   pattern_singleton = parse_singleton_identity(sigid, singleton);
 }
 if(pattern_singleton){
   if(load(c,&nc))goto fail;
   for(int i=0;i<nc;i++){
     if(!strcmp(c[i].type,"SINGLE_SIGNAL")&&!strcmp(c[i].s[0],singleton)){
       if(put(json,sizeof(json),&off,"{\"matches\":[" )||
          emit(json,sizeof(json),&off,&matches,&c[i],"SINGLE_SIGNAL")||
          put(json,sizeof(json),&off,"]}"))goto fail;
       goto persist;
     }
   }
   /* Valid singleton identity, but no corresponding catalogue entry. */
   off=0;
   goto persist;
 }

 free(sigid);sigid=NULL;free(seq);seq=NULL;free(co);co=NULL;
 if(p.n&&load(c,&nc))goto fail;
 /* Relationship-derived exact singleton remains supported. */
 if(p.n==1&&p.g[0].n==1){
  for(int i=0;i<nc;i++)if(!strcmp(c[i].type,"SINGLE_SIGNAL")&&!strcmp(c[i].s[0],p.g[0].s[0])){
   if(put(json,sizeof(json),&off,"{\"matches\":[" )||
      emit(json,sizeof(json),&off,&matches,&c[i],"SINGLE_SIGNAL")||
      put(json,sizeof(json),&off,"]}"))goto fail;
   goto persist;
  }
 }
 if(put(json,sizeof(json),&off,"{\"matches\":["))goto fail;
 /* Co-occurrence: greedily select largest uncovered subset in each group. */
 for(int g=0;g<p.n;g++){
  int covered[NS]={0};
  for(int size=NR;size>=2;size--)for(int i=0;i<nc;i++){
   if(strcmp(c[i].type,"CO_OCCURRENCE")||c[i].n!=size)continue;
   int ix[NR],ok=1;
   for(int j=0;j<size;j++){ix[j]=-1;for(int k=0;k<p.g[g].n;k++)if(!covered[k]&&!strcmp(c[i].s[j],p.g[g].s[k])){ix[j]=k;break;}if(ix[j]<0){ok=0;break;}for(int z=0;z<j;z++)if(ix[z]==ix[j])ok=0;}
   if(!ok)continue;if(emit(json,sizeof(json),&off,&matches,&c[i],"CO_OCCURRENCE"))goto fail;for(int j=0;j<size;j++)covered[ix[j]]=1;
  }
 }
 /* Sequence: longest contiguous run of singleton groups first, then advance. */
 {int used[NG]={0},cursor=0;while(cursor<p.n){
  int best=-1,bl=0,be=-1;
  for(int i=0;i<nc;i++){if(strcmp(c[i].type,"SEQUENCE")||c[i].n<2||c[i].n<=bl)continue;
   for(int s=cursor;s+c[i].n<=p.n;s++){int ok=1;for(int j=0;j<c[i].n;j++)if(used[s+j]||p.g[s+j].n!=1||strcmp(p.g[s+j].s[0],c[i].s[j])){ok=0;break;}if(ok){best=i;bl=c[i].n;be=s+bl;break;}}
  }
  if(best<0){cursor++;continue;}if(emit(json,sizeof(json),&off,&matches,&c[best],"SEQUENCE"))goto fail;for(int j=be-bl;j<be;j++)used[j]=1;cursor=be;
 }}
 if(put(json,sizeof(json),&off,"]}"))goto fail;if(!matches)off=0;
persist:
 if(sqlite3_prepare_v2(db,"UPDATE pdm_interpretation SET mset_dimension=? WHERE pattern_id=? AND state<3",-1,&st,NULL)!=SQLITE_OK)goto fail;
 if(off)sqlite3_bind_text(st,1,json,(int)off,SQLITE_TRANSIENT);else sqlite3_bind_null(st,1);
 sqlite3_bind_int64(st,2,pid);rc=sqlite3_step(st);sqlite3_finalize(st);
 free(sigid);free(seq);free(co);
 PDM_DB_RETURN(rc==SQLITE_DONE?0:-1)
fail:
 if(st)sqlite3_finalize(st);free(sigid);free(seq);free(co);LOG_ERROR("M-set enrichment failed for pattern_id=%lld",(long long)pid);PDM_DB_RETURN(-1)
}
