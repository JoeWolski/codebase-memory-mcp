/* Relink static build declarations after all files have been extracted.
 * No CALLS edges are synthesized for build or schema dependencies. */
#include "pipeline/pipeline_internal.h"
#include "foundation/hash_table.h"
#include "foundation/compat_fs.h"
#include "foundation/arena.h"
#include "graph_buffer/graph_buffer.h"
#include "yyjson/yyjson.h"
#include <string.h>
#include <stdlib.h>
#ifndef _WIN32
#include <fnmatch.h>
#endif

typedef const cbm_gbuf_node_t node_t;
typedef struct {
    cbm_gbuf_t *gb;
    const char *project, *root;
    CBMHashTable *files;
    node_t **list;
    int count;
    CBMArena arena;
} links_t;

static void edge(links_t *l,node_t *src,node_t *dst,const char *kind,const char *condition) {
    if (!src || !dst || src==dst) return;
    if (!condition || !*condition) {
        cbm_gbuf_insert_edge(l->gb,src->id,dst->id,kind,"{}");
        return;
    }
    yyjson_mut_doc *d=yyjson_mut_doc_new(NULL);
    yyjson_mut_val *o=yyjson_mut_obj(d);
    yyjson_mut_doc_set_root(d,o);
    yyjson_mut_obj_add_str(d,o,"condition",condition);
    char *props=yyjson_mut_write(d,0,NULL);
    if (props) cbm_gbuf_insert_edge(l->gb,src->id,dst->id,kind,props);
    free(props);
    yyjson_mut_doc_free(d);
}

static int file_order(const void *a, const void *b) {
    return strcmp((*(node_t *const *)a)->file_path, (*(node_t *const *)b)->file_path);
}

#ifndef _WIN32
static bool subpackage(links_t *l,const char *path,size_t start) {
    for (const char *s=path+start;*s;s++) {
        if (*s!='/') continue;
        /* Excluded BUILD files still establish package boundaries. */
        static const char *const names[] = {"BUILD", "BUILD.bazel"};
        for (int i = 0; i < 2; i++) {
            char local[4096];
            int n = snprintf(local,sizeof(local),"%.*s/%s",(int)(s-path),path,names[i]);
            if (n < 0 || (size_t)n >= sizeof(local) || cbm_ht_has(l->files,local)) return true;
            if (!l->root) continue;
            char full[4096];
            n = snprintf(full,sizeof(full),"%s/%s",l->root,local);
            if (n < 0 || (size_t)n >= sizeof(full)) return true;
            cbm_path_info_t st;
            if (!cbm_path_info_utf8(full,&st) && st.is_regular && !st.is_symlink) return true;
        }
    }
    return false;
}

static bool matches(const char *pattern,const char *path) {
    /* Only a whole ** segment can consume a slash. Remember the last
     * recursive wildcard so repeated ** never cause exponential recursion. */
    const char *retry = NULL, *rest = NULL;
    while (*path) {
        const char *slash = strchr(pattern,'/');
        size_t len = slash ? (size_t)(slash-pattern) : strlen(pattern);
        if (len == 2 && !strncmp(pattern,"**",2)) {
            if (!slash) return true;
            rest = pattern = slash+1;
            retry = path;
            continue;
        }
        const char *end = strchr(path,'/');
        size_t bytes = end ? (size_t)(end-path) : strlen(path);
        char part[256], name[256];
        if (len >= sizeof(part) || bytes >= sizeof(name)) return false;
        memcpy(part,pattern,len);
        part[len] = 0;
        memcpy(name,path,bytes);
        name[bytes] = 0;
        if (!fnmatch(part,name,0)) {
            if (!slash && !end) return true;
            if (slash && end) { pattern=slash+1; path=end+1; continue; }
        }
        if (!retry || !(retry=strchr(retry,'/'))) return false;
        path = ++retry;
        pattern = rest;
    }
    return false;
}
#endif

static void member(links_t *l,node_t *target,const char *pkg,const char *attr,
                   const char *condition,const char *v,const char *excluded) {
    if (*v=='@' || !*v || !strcmp(attr,"exclude")) return;
    const char *label;
    if (!strncmp(v,"//",2)) {
        label=strchr(v,':')?v:cbm_arena_sprintf(&l->arena,"%s:%s",v,strrchr(v,'/')+1);
    } else label=cbm_arena_sprintf(&l->arena,"//%s:%s",pkg,*v==':'?v+1:v);
    const char *kind=!strcmp(attr,"srcs")?"BAZEL_SOURCE":
                     !strcmp(attr,"hdrs")?"BAZEL_HEADER":
                     !strcmp(attr,"data")?"BAZEL_DATA":
                     !strcmp(attr,"actual")?"BAZEL_ALIAS":
                     !strcmp(attr,"outs")?"BAZEL_OUTPUT":"BAZEL_DEPENDS_ON";
    node_t *dep=cbm_gbuf_find_by_qn(l->gb,cbm_arena_sprintf(&l->arena,"%s.%s",l->project,label));
    if (dep && !excluded) {edge(l,target,dep,kind,condition);return;}
    const char *sep=strchr(label,':');
    if (!sep || sep<label+2) return;
    const char *prefix=sep==label+2?"":cbm_arena_sprintf(&l->arena,"%.*s/",(int)(sep-label-2),label+2);
    const char *path=cbm_arena_sprintf(&l->arena,"%s%s",prefix,sep+1);
    if (!excluded) {
        edge(l,target,cbm_ht_get(l->files,path),kind,condition);
        return;
    }
#ifndef _WIN32
    size_t len=strlen(prefix);
    int first=0, last=l->count;
    while (first < last) {
        int mid=first+(last-first)/2;
        if (strcmp(l->list[mid]->file_path,prefix)<0) first=mid+1;
        else last=mid;
    }
    for (int i=first;i<l->count;i++) {
        const char *file=l->list[i]->file_path;
        if (strncmp(file,prefix,len)) break;
        if (!strncmp(file,"@bazel-headers/",15) || !matches(sep+1,file+len) || subpackage(l,file,len)) continue;
        bool skip=false;
        for (const char *x=excluded;x && *x;x+=strlen(x)+1)
            if (matches(x,file+len)) { skip=true; break; }
        if (!skip) edge(l,target,l->list[i],kind,condition);
    }
#else
    (void)excluded;
#endif
}

static void target_links(links_t *l,node_t *n,yyjson_val *o) {
    const char *colon=strchr(n->name,':');
    const char *text=yyjson_get_str(yyjson_obj_get(o,"references"));
    if (!colon || colon<n->name+2 || !text) return;
    const char *pkg=cbm_arena_strndup(&l->arena,n->name+2,(size_t)(colon-n->name-2));
    char *rows=cbm_arena_strdup(&l->arena,text);
    char *excluded=cbm_arena_calloc(&l->arena,strlen(text)+2);
    if (!rows || !excluded) return;
    const char *limit = rows + strlen(text);
    for (char *row=rows; row<limit;) {
        char *nl = strchr(row,'\n');
        if (!nl) return;
        *nl=0;
        row=nl+1;
    }
    /* Rows for one glob are contiguous, including its exclusions. */
    char *group = NULL;
    for (char *row=rows; row<limit;) {
        char *next=row+strlen(row)+1;
        char *cond=strchr(row,'\t');
        if (!cond) break;
        *cond++=0;
        char *value=strchr(cond,'\t');
        if (!value) break;
        *value++=0;
        char *id = strchr(row,'#');
        if (id) {
            *id++ = 0;
            if (!group || strcmp(group,id)) {
                group=id;
                char *out=excluded;
                for (char *x=next; x<limit; x+=strlen(x)+1) {
                    const char *key=strchr(x,'#'), *tab=strchr(x,'\t');
                    if (!key || !tab || key>=tab || (size_t)(tab-key-1)!=strlen(id) ||
                        strncmp(key+1,id,strlen(id))) break;
                    if (strncmp(x,"exclude#",8)) continue;
                    const char *pat=strrchr(x,'\t')+1;
                    size_t bytes=strlen(pat)+1;
                    memcpy(out,pat,bytes);
                    out+=bytes;
                }
                *out=0;
            }
        }
        member(l,n,pkg,row,cond,value,id ? excluded : NULL);
        row=next;
    }
}

static void schema_links(links_t *l,node_t *n,yyjson_val *o) {
    const char *parent=yyjson_get_str(yyjson_obj_get(o,"parent_class"));
    const char *sig=yyjson_get_str(yyjson_obj_get(o,"signature"));
    if (!parent) return;
    edge(l,cbm_gbuf_find_by_qn(l->gb,parent),n,"RBUF_MEMBER",NULL);
    if (!sig || strcmp(n->label,"RbufField")) return;
    const char *scope=strrchr(parent,'.');
    if (!scope) return;
    scope++;
    const char *ns=strrchr(scope,':');
    size_t prefix=ns?(size_t)(ns-scope+1):0;
    for (const char *s=sig;*s;) {
        const char *end=strchr(s,' ');
        if (!end) break;
        if ((*s>='A' && *s<='Z') || (*s>='a' && *s<='z') || *s=='_') {
            const char *type=cbm_arena_strndup(&l->arena,s,(size_t)(end-s));
            const char *full=strstr(type,"::")?type:
                cbm_arena_sprintf(&l->arena,"%.*s%s",(int)prefix,scope,type);
            const char *base=strrchr(full,':');
            node_t **candidates=NULL;
            int count=0;
            cbm_gbuf_find_by_name(l->gb,base?base+1:full,&candidates,&count);
            node_t *resolved=NULL;
            for (int i=0;i<count;i++) {
                node_t *dst=candidates[i];
                if (strcmp(dst->label,"RbufSchema") && strcmp(dst->label,"RbufEnum")) continue;
                const char *symbol=strrchr(dst->qualified_name,'.');
                if (!symbol || strcmp(symbol+1,full)) continue;
                if (!strcmp(dst->file_path,n->file_path)) {resolved=dst;break;}
                node_t *src_file=cbm_ht_get(l->files,n->file_path);
                node_t *dst_file=cbm_ht_get(l->files,dst->file_path);
                if (!src_file || !dst_file) continue;
                const cbm_gbuf_edge_t **includes=NULL;
                int total=0;
                cbm_gbuf_find_edges_by_source_type(l->gb,src_file->id,"RBUF_INCLUDE",&includes,&total);
                bool visible=false;
                for (int k=0;k<total;k++) if (includes[k]->target_id==dst_file->id) visible=true;
                if (!visible) continue;
                if (resolved) {resolved=NULL;break;}
                resolved=dst;
            }
            edge(l,n,resolved,"RBUF_TYPE",NULL);
        }
        s=end+1;
    }
}

void cbm_pipeline_build_links(cbm_pipeline_ctx_t *ctx) {
    links_t l={.gb=ctx->gbuf,.project=ctx->project_name,.root=ctx->repo_path};
    if (cbm_gbuf_find_by_label(l.gb,"File",&l.list,&l.count) || !l.count) return;
    l.files=cbm_ht_create((uint32_t)l.count);
    if (!l.files) return;
    /* Graph label arrays are borrowed. Sort an independent package index. */
    node_t **index=malloc((size_t)l.count*sizeof(*index));
    if (!index) { cbm_ht_free(l.files); return; }
    memcpy(index,l.list,(size_t)l.count*sizeof(*index));
    qsort(index,(size_t)l.count,sizeof(*index),file_order);
    l.list=index;
    cbm_arena_init(&l.arena);
    for (int i=0;i<l.count;i++) cbm_ht_set(l.files,l.list[i]->file_path,(void *)l.list[i]);
    static const char *const kinds[]={"BazelTarget","RbufInclude","RbufSchema","RbufEnum","RbufField","RbufValue",NULL};
    for (int k=0;kinds[k];k++) {
        node_t **nodes=NULL;
        int count=0;
        cbm_gbuf_find_by_label(l.gb,kinds[k],&nodes,&count);
        for (int i=0;i<count;i++) {
            node_t *n=nodes[i];
            node_t *file=cbm_ht_get(l.files,n->file_path);
            if (!strcmp(n->label,"RbufInclude")) {
                edge(&l,file,cbm_ht_get(l.files,n->name),"RBUF_INCLUDE",NULL);
                continue;
            }
            edge(&l,file,n,"DEFINES",NULL);
            yyjson_doc *doc=yyjson_read(n->properties_json,strlen(n->properties_json),0);
            if (!doc) continue;
            if (!strcmp(n->label,"BazelTarget")) target_links(&l,n,yyjson_doc_get_root(doc));
            else schema_links(&l,n,yyjson_doc_get_root(doc));
            yyjson_doc_free(doc);
            cbm_arena_reset(&l.arena);
        }
    }
    cbm_arena_destroy(&l.arena);
    free(index);
    cbm_ht_free(l.files);
}
