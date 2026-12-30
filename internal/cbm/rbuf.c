/* RBUF declarations are delimited by braces and semicolons. Tokenize once,
 * keeping qualified names intact and ignoring delimiters in comments. */
#include "cbm.h"
#include "arena.h"
#include <ctype.h>
#include <string.h>

typedef struct {
    const char *s;
    unsigned line;
} token_t;

static void incomplete(CBMExtractCtx *ctx, unsigned line) {
    ctx->result->parse_incomplete = true;
    ctx->result->error_ranges = cbm_arena_sprintf(ctx->arena, "%u-%u", line, line);
    ctx->result->error_region_count = 1;
}

static bool word(unsigned char c) {
    return isalnum(c) || c == '_';
}

static int tokenize(CBMExtractCtx *ctx, token_t *out, int limit) {
    const char *s = ctx->source, *end = s + ctx->source_len;
    int count = 0;
    unsigned line = 1;
    while (s < end) {
        if (isspace((unsigned char)*s)) {
            if (*s++ == '\n') line++;
            continue;
        }
        if (end-s >= 2 && s[0] == '/' && s[1] == '/') {
            while (s < end && *s != '\n') s++;
            continue;
        }
        if (end-s >= 2 && s[0] == '/' && s[1] == '*') {
            s += 2;
            while (end-s >= 2 && (s[0] != '*' || s[1] != '/')) {
                if (*s++ == '\n') line++;
            }
            if (end-s < 2) { incomplete(ctx,line); break; }
            s += 2;
            continue;
        }
        if (count == limit) { incomplete(ctx,line); break; }
        const char *start = s;
        if (*s == '"') {
            start = ++s;
            while (s < end && *s != '"' && *s != '\n') s++;
            if (s == end || *s != '"') { incomplete(ctx,line); break; }
        } else if (word((unsigned char)*s)) {
            while (s < end) {
                if (word((unsigned char)*s)) s++;
                else if (end-s > 2 && s[0] == ':' && s[1] == ':') s += 2;
                else break;
            }
        } else s++;
        out[count++] = (token_t){cbm_arena_strndup(ctx->arena,start,(size_t)(s-start)),line};
        if (s < end && *s == '"') s++;
    }
    return count;
}

void cbm_extract_rbuf(CBMExtractCtx *ctx) {
    CBMArena *a = ctx->arena;
    int limit = ctx->source_len < 100000 ? ctx->source_len : 100000;
    token_t *t = cbm_arena_alloc(ctx->scratch, sizeof(*t)*(size_t)(limit+1));
    if (!t) { incomplete(ctx,1); return; }
    int n = tokenize(ctx,t,limit);
    const char *ns = "";
    for (int i=0; i<n;) {
        token_t key = t[i++];
        if (!strcmp(key.s,";")) continue;
        if (!strcmp(key.s,"[") && i<n && !strcmp(t[i].s,"[")) {
            while (i+1<n && (strcmp(t[i].s,"]") || strcmp(t[i+1].s,"]"))) i++;
            if (i+1>=n) { incomplete(ctx,key.line); break; }
            i+=2;
            continue;
        }
        if (i >= n) { incomplete(ctx,key.line); break; }
        token_t name = t[i++];
        bool en = !strcmp(key.s,"enum");
        bool include = !strcmp(key.s,"include");
        if (include || !strcmp(key.s,"namespace")) {
            if (!include) ns = name.s;
            else {
                CBMDefinition d = {.label="RbufInclude",.name=name.s,.file_path=ctx->rel_path,
                    .qualified_name=cbm_arena_sprintf(a,"%s.include.%s",ctx->module_qn,name.s),
                    .start_line=key.line,.end_line=name.line};
                cbm_defs_push(&ctx->result->defs,a,d);
            }
            if (i>=n || strcmp(t[i++].s,";")) { incomplete(ctx,key.line); break; }
            continue;
        }
        if (!en && strcmp(key.s,"schema")) { incomplete(ctx,key.line); break; }
        if (en && i+1<n && !strcmp(t[i].s,":")) i+=2;
        if (i>=n || strcmp(t[i++].s,"{")) { incomplete(ctx,key.line); break; }
        const char *qn = cbm_arena_sprintf(a,"%s.%s%s%s",ctx->module_qn,ns,*ns?"::":"",name.s);
        CBMDefinition d = {.label=en?"RbufEnum":"RbufSchema",.name=name.s,.qualified_name=qn,
            .file_path=ctx->rel_path,.start_line=key.line,.end_line=name.line};
        int parent = ctx->result->defs.count;
        cbm_defs_push(&ctx->result->defs,a,d);
        const char *group=NULL;
        while (i<n) {
            if (!strcmp(t[i].s,"}")) {
                if (!group) break;
                group=NULL;
                i++;
                continue;
            }
            if (i+2<n && !strcmp(t[i].s,"group") && !strcmp(t[i+2].s,"{")) {
                group=t[i+1].s;
                i+=3;
                continue;
            }
            int begin=i, depth=0, member=-1;
            size_t bytes=1;
            while (i<n && strcmp(t[i].s,";") && strcmp(t[i].s,"}")) {
                const char *v=t[i].s;
                if (!strcmp(v,"<")) depth++;
                if (!strcmp(v,">")) depth--;
                if (!depth && word((unsigned char)*v) && (!en || i==begin)) member=i;
                bytes+=strlen(v)+1;
                i++;
            }
            if (i>=n || strcmp(t[i].s,";") || depth || member<begin || (!en && member==begin)) {
                incomplete(ctx,t[begin].line);
                return;
            }
            char *sig=cbm_arena_alloc(a,bytes);
            if (!sig) return;
            char *next=sig;
            for (int j=begin;j<i;j++) {
                size_t len=strlen(t[j].s);
                memcpy(next,t[j].s,len);
                next+=len;
                *next++=' ';
            }
            next[-1]=0;
            CBMDefinition field={.label=en?"RbufValue":"RbufField",.name=t[member].s,
                .qualified_name=cbm_arena_sprintf(a,"%s.%s",qn,t[member].s),
                .file_path=ctx->rel_path,.start_line=t[begin].line,.end_line=t[i].line,
                .parent_class=qn,.signature=sig};
            if (group) {
                const char **kv=cbm_arena_alloc(a,3*sizeof(*kv));
                if (!kv) return;
                kv[0]="group"; kv[1]=group; kv[2]=NULL;
                field.extra_props=kv;
            }
            cbm_defs_push(&ctx->result->defs,a,field);
            i++;
        }
        if (i>=n) { incomplete(ctx,key.line); break; }
        if (parent < ctx->result->defs.count) ctx->result->defs.items[parent].end_line=t[i].line;
        i++;
    }
}
