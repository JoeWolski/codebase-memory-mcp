/* Static BUILD declarations only. Do not execute rules or expand macros. */
#include "cbm.h"
#include "arena.h"
#include "helpers.h"
#include "tree_sitter/api.h"
#include <string.h>
#include <stdio.h>

static TSNode field(TSNode n, const char *key) {
    return ts_node_child_by_field_name(n,key,(uint32_t)strlen(key));
}

static const char *literal(CBMExtractCtx *ctx, TSNode n) {
    if (ts_node_is_null(n) || strcmp(ts_node_type(n),"string")) return NULL;
    const char *p = cbm_node_text(ctx->arena,n,ctx->source);
    size_t len = p ? strlen(p) : 0;
    if (len<2 || (*p!='\'' && *p!='"') || p[len-1]!=*p || strpbrk(p,"\n\t\\\r")) return NULL;
    return cbm_arena_strndup(ctx->arena,p+1,len-2);
}

typedef struct {
    char *buf;
    size_t used, capacity;
    bool incomplete;
    unsigned group;
} refs_t;

/* Accept only patterns understood by the file-only segment matcher. */
static bool glob_pattern(const char *p) {
    if (!*p || strpbrk(p, "[]?:")) return false;
    for (;;) {
        size_t n = strcspn(p, "/");
        if (!n || n >= 256 || (n == 1 && *p == '.') ||
            (n == 2 && !strncmp(p, "..", 2))) return false;
        const char *star = strstr(p, "**");
        if (star && star < p + n && n != 2) return false;
        if (!p[n]) return true;
        p += n + 1;
    }
}

/* Each row stores attribute, condition and literal. Dynamic expressions are
 * marked unresolved rather than mistaking strings inside them for labels. */
static void refs(CBMExtractCtx *ctx, refs_t *r, TSNode n, const char *attr,
                 const char *condition, int depth) {
    if (ts_node_is_null(n) || depth>32) { r->incomplete=true; return; }
    const char *kind=ts_node_type(n);
    if (!strcmp(kind,"comment")) return;
    const char *v=literal(ctx,n);
    if (v) {
        if (r->group && !glob_pattern(v)) { r->incomplete=true; return; }
        size_t left=r->capacity-r->used;
        int k = r->group
            ? snprintf(r->buf+r->used,left,"%s#%u\t%s\t%s\n",attr,r->group,condition,v)
            : snprintf(r->buf+r->used,left,"%s\t%s\t%s\n",attr,condition,v);
        if (k<0 || (size_t)k>=left) { r->buf[r->used]=0; r->incomplete=true; }
        else r->used+=(size_t)k;
        return;
    }
    if (!strcmp(kind,"call")) {
        TSNode fn=field(n,"function"), args=field(n,"arguments");
        if (ts_node_is_null(fn) || ts_node_is_null(args)) { r->incomplete=true; return; }
        const char *name=cbm_node_text(ctx->arena,fn,ctx->source);
        if (!strcmp(name,"select")) {
            refs(ctx,r,ts_node_named_child(args,0),attr,condition,depth+1);
        } else if (!strcmp(name,"glob")) {
            if (r->group) { r->incomplete=true; return; }
            size_t start = r->used;
            bool prior = r->incomplete;
            r->incomplete = false;
            r->group = ts_node_start_byte(n) + 1;
            TSNode lists[2] = {0};
            unsigned positional = 0;
            bool keyword = false;
            for (uint32_t i=0; i<ts_node_named_child_count(args); i++) {
                TSNode arg = ts_node_named_child(args,i);
                if (!strcmp(ts_node_type(arg),"comment")) continue;
                unsigned slot;
                if (!strcmp(ts_node_type(arg),"keyword_argument")) {
                    keyword = true;
                    TSNode key = field(arg,"name"), val = field(arg,"value");
                    if (ts_node_is_null(key) || ts_node_is_null(val)) { r->incomplete=true; break; }
                    const char *k = cbm_node_text(ctx->arena,key,ctx->source);
                    if (!strcmp(k,"include")) slot=0;
                    else if (!strcmp(k,"exclude")) slot=1;
                    else {
                        const char *option=cbm_node_text(ctx->arena,val,ctx->source);
                        if (!strcmp(k,"allow_empty") && (!strcmp(option,"True") || !strcmp(option,"False"))) continue;
                        if (!strcmp(k,"exclude_directories") && !strcmp(option,"1")) continue;
                        r->incomplete=true;
                        break;
                    }
                    arg=val;
                } else {
                    if (keyword || positional >= 2) { r->incomplete=true; break; }
                    slot=positional++;
                }
                if (!ts_node_is_null(lists[slot]) || strcmp(ts_node_type(arg),"list")) {
                    r->incomplete=true;
                    break;
                }
                lists[slot]=arg;
            }
            if (ts_node_is_null(lists[0])) r->incomplete=true;
            /* Keep exclusions after includes regardless of keyword order. */
            for (unsigned slot=0; slot<2 && !r->incomplete; slot++) {
                if (ts_node_is_null(lists[slot])) continue;
                for (uint32_t i=0; i<ts_node_named_child_count(lists[slot]); i++) {
                    TSNode item=ts_node_named_child(lists[slot],i);
                    if (!strcmp(ts_node_type(item),"comment")) continue;
                    if (!literal(ctx,item)) { r->incomplete=true; break; }
                    refs(ctx,r,item,slot ? "exclude" : attr,condition,depth+1);
                }
            }
            if (r->incomplete) r->buf[r->used=start] = 0;
            r->group = 0;
            r->incomplete |= prior;
        } else r->incomplete=true;
        return;
    }
    if (!strcmp(kind,"pair")) {
        const char *key=literal(ctx,field(n,"key"));
        if (key) refs(ctx,r,field(n,"value"),attr,key,depth+1);
        else r->incomplete=true;
        return;
    }
    if (strcmp(kind,"list") && strcmp(kind,"tuple") && strcmp(kind,"dictionary") &&
        strcmp(kind,"parenthesized_expression") && strcmp(kind,"binary_operator")) {
        r->incomplete=true;
        return;
    }
    for (uint32_t i=0;i<ts_node_named_child_count(n);i++)
        refs(ctx,r,ts_node_named_child(n,i),attr,condition,depth+1);
}

typedef struct binding {
    const char *local,*remote,*module;
    struct binding *next;
} binding_t;

void cbm_extract_bazel(CBMExtractCtx *ctx) {
    const char *slash=strrchr(ctx->rel_path,'/');
    const char *base=slash?slash+1:ctx->rel_path;
    if (strcmp(base,"BUILD") && strcmp(base,"BUILD.bazel")) return;
    CBMArena *a=ctx->arena;
    const char *pkg=slash?cbm_arena_strndup(a,ctx->rel_path,(size_t)(slash-ctx->rel_path)):"";
    binding_t *loads=NULL;
    for (uint32_t i=0;i<ts_node_named_child_count(ctx->root);i++) {
        TSNode n=ts_node_named_child(ctx->root,i);
        if (!strcmp(ts_node_type(n),"expression_statement")) n=ts_node_named_child(n,0);
        if (ts_node_is_null(n) || strcmp(ts_node_type(n),"call")) continue;
        TSNode fn=field(n,"function"), args=field(n,"arguments");
        if (ts_node_is_null(fn) || ts_node_is_null(args)) continue;
        const char *rule=cbm_node_text(a,fn,ctx->source);
        uint32_t count=ts_node_named_child_count(args);
        if (!strcmp(rule,"load")) {
            const char *module=literal(ctx,ts_node_named_child(args,0));
            for (uint32_t j=1;module && j<count;j++) {
                TSNode arg=ts_node_named_child(args,j), key=field(arg,"name");
                const char *remote=literal(ctx,ts_node_is_null(key)?arg:field(arg,"value"));
                if (!remote) continue;
                binding_t *b=cbm_arena_alloc(a,sizeof(*b));
                if (!b) return;
                *b=(binding_t){ts_node_is_null(key)?remote:cbm_node_text(a,key,ctx->source),remote,module,loads};
                loads=b;
            }
            continue;
        }
        const char *name=NULL, *expression=NULL;
        size_t cap=(size_t)(ts_node_end_byte(n)-ts_node_start_byte(n))*10+128;
        refs_t r={.buf=cbm_arena_alloc(a,cap),.capacity=cap};
        if (!r.buf) return;
        r.buf[0]=0;
        for (uint32_t j=0;j<count;j++) {
            TSNode arg=ts_node_named_child(args,j), key=field(arg,"name");
            if (ts_node_is_null(key)) continue;
            const char *attr=cbm_node_text(a,key,ctx->source);
            TSNode value=field(arg,"value");
            if (!strcmp(attr,"name")) {
                name=literal(ctx,value);
                if (!name && !ts_node_is_null(value))
                    expression=cbm_node_text(a,value,ctx->source);
            }
            else if (!strcmp(attr,"srcs") || !strcmp(attr,"hdrs") || !strcmp(attr,"data") ||
                     !strcmp(attr,"actual") || !strcmp(attr,"outs") || !strcmp(attr,"deps") ||
                     !strcmp(attr,"implementation_deps") || !strcmp(attr,"python_deps"))
                refs(ctx,&r,value,attr,"",0);
        }
        if (expression) {
            /* Preserve the original call for inspection without fabricating a label. */
            CBMDefinition unresolved = {
                .label = "BazelExpression", .name = rule, .file_path = ctx->rel_path,
                .qualified_name = cbm_arena_sprintf(a, "%s.computed.%u", ctx->module_qn,
                                                    ts_node_start_byte(n)),
                .start_line = ts_node_start_point(n).row + 1,
                .end_line = ts_node_end_point(n).row + 1, .signature = expression};
            cbm_defs_push(&ctx->result->defs, a, unresolved);
            continue;
        }
        if (!name || !*name) continue;
        const char *label=cbm_arena_sprintf(a,"//%s:%s",pkg,name);
        const char *origin=rule;
        for (binding_t *b=loads;b;b=b->next) if (!strcmp(rule,b->local)) {
            origin=cbm_arena_sprintf(a,"%s%%%s",b->module,b->remote);
            break;
        }
        const char **props=cbm_arena_alloc(a,9*sizeof(*props));
        if (!props) return;
        const char *kv[]={"rule",rule,"callee",origin,"references",r.buf,
                          "resolution",r.incomplete?"partial":"literal",NULL};
        memcpy(props,kv,sizeof(kv));
        CBMDefinition def={.label="BazelTarget",.name=label,.file_path=ctx->rel_path,
            .qualified_name=cbm_arena_sprintf(a,"%s.%s",ctx->project,label),
            .start_line=ts_node_start_point(n).row+1,.end_line=ts_node_end_point(n).row+1,
            .extra_props=props};
        cbm_defs_push(&ctx->result->defs,a,def);
    }
}
