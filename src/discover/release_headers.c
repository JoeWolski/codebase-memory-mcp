/* Opt-in, manifest-only discovery of downloaded Bazel release headers.
 * Only the user's private cache can grant access to an external directory. */
#include "discover/release_headers.h"
#ifdef __linux__
#include "foundation/platform.h"
#include "foundation/workspace.h"
#include "foundation/log.h"
#include "foundation/hash_table.h"
#include "foundation/sha256.h"
#include "yyjson/yyjson.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <linux/openat2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#define LOCATOR ":cbm-release:"
#include <unistd.h>

#define PAYLOAD "+release_packages+third_party_payload_"
#define CAP 4096
static int beneath(int dir, const char *name, int flags) {
    struct open_how how = {.flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK | flags,
        .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS};
    return (int)syscall(SYS_openat2, dir, name, &how, sizeof(how));
}

static yyjson_doc *read_json(int fd, bool private_file) {
    if (fd < 0) return NULL;
    struct stat st;
    yyjson_doc *doc = NULL;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size > 0 &&
        st.st_size <= 64 * 1024 * 1024 &&
        (!private_file || (st.st_uid == geteuid() && !(st.st_mode & 077)))) {
        size_t size = (size_t)st.st_size;
        char *buf = malloc(size);
        if (buf && read(fd, buf, size) == st.st_size) doc = yyjson_read(buf, size, 0);
        free(buf);
    }
    close(fd);
    return doc;
}

static bool component(const char *s) {
    return s && *s && *s != '.' && !strpbrk(s, "/\\");
}

static bool excluded(yyjson_val *patterns, const char *s) {
    size_t i, n;
    yyjson_val *v;
    yyjson_arr_foreach(patterns, i, n, v) {
        if (!yyjson_is_str(v) || !fnmatch(yyjson_get_str(v), s, 0)) return true;
    }
    return false;
}

static bool header(const char *s) {
    static const char *const types[] = {".h",".hh",".hpp",".hxx",".inc",".inl",".ipp",".cuh",".H",NULL};
    const char *base = strrchr(s, '/');
    base = base ? base + 1 : s;
    const char *ext = strrchr(base, '.');
    if (!ext) return *base >= 'A' && *base <= 'Z' && !strncmp(s,"Eigen/",6);
    for (int i = 0; types[i]; i++) if (!strcmp(types[i], ext)) return true;
    return false;
}

typedef struct {
    const char *platform;
    yyjson_val *config;
    cbm_header_sink sink;
    void *data;
    const char *wanted;
    const char *boundary;
    int result;
    int decoded, reused;
    int packages;
    int excluded;
    int64_t bytes;
    int skipped;
    int accepted;
} inventory_t;

/* Bounded four-probe inventory cache. Only the list of regular file
 * names is cached. Active links, user exclusions, path validation and
 * checked opens are repeated on every explicit scan. Never deserialize a
 * pointer or let a cache entry name a physical root. */
#define MANIFEST_CAP (64 * 1024 * 1024)
static char *read_bytes(int fd, bool owner, size_t *len) {
    struct stat st;
    if (fd < 0) return NULL;
    char *buf = NULL;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size <= MANIFEST_CAP &&
        (!owner || (st.st_uid == geteuid() && !(st.st_mode & 077)))) {
        *len = (size_t)st.st_size;
        buf = malloc(*len);
        if (buf && read(fd, buf, *len) != st.st_size) { free(buf); buf = NULL; }
    }
    close(fd);
    return buf;
}

static char *manifest_paths(inventory_t *inv, int dir, size_t *length) {
    size_t n = 0;
    char *raw = read_bytes(beneath(dir, "release-files.json", 0), false, &n);
    if (!raw) return NULL;
    char key[65], hash[65], path[CAP], tmp[CAP];
    cbm_sha256_hex(raw, n, key);
    const char *base = cbm_resolve_cache_dir();
    bool cache = !inv->wanted && base;
    size_t bytes = 0;
    char *record = NULL;
    for (int probe = 0; cache && probe < 4; probe++) {
        int size = snprintf(path, sizeof(path), "%s/header-list-v1-%.3s", base, key + 3*probe);
        if (size <= 0 || size >= CAP - 16) { cache = false; break; }
        record = read_bytes(open(path, O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK), true, &bytes);
        if (!record) break;
        if (bytes >= 128 && !memcmp(record + 64, key, 64) &&
            (bytes == 128 || !record[bytes-1])) {
            cbm_sha256_hex(record + 64, bytes - 64, hash);
            if (!memcmp(record, hash, 64)) {
                inv->reused++;
                free(raw);
                *length = bytes - 128;
                return record;
            }
        }
        free(record);
    }
    inv->decoded++;
    yyjson_doc *doc = yyjson_read(raw, n, 0);
    free(raw);
    yyjson_val *list = yyjson_obj_get(yyjson_doc_get_root(doc), "files");
    if (!yyjson_is_arr(list)) { yyjson_doc_free(doc); return NULL; }
    record = malloc(n + 128);
    if (!record) { yyjson_doc_free(doc); return NULL; }
    bytes = 128;
    size_t i, total;
    yyjson_val *item;
    yyjson_arr_foreach(list, i, total, item) {
        yyjson_val *v = yyjson_obj_get(item, "path");
        const char *name = yyjson_get_str(v);
        if (!name || !yyjson_equals_str(yyjson_obj_get(item,"kind"), "file") ||
            strlen(name) != yyjson_get_len(v) || strncmp(name, "include/", 8)) continue;
        size_t len = strlen(name) + 1;
        memcpy(record + bytes, name, len);
        bytes += len;
    }
    yyjson_doc_free(doc);
    *length = bytes - 128;
    if (cache && bytes <= 1024 * 1024) {
        memcpy(record + 64, key, 64);
        cbm_sha256_hex(record + 64, bytes - 64, hash);
        memcpy(record, hash, 64);
        snprintf(tmp, sizeof(tmp), "%s.XXXXXX", path);
        int fd = mkstemp(tmp);
        if (fd >= 0) {
            bool ok = write(fd, record, bytes) == (ssize_t)bytes;
            if (close(fd) || !ok || rename(tmp, path)) unlink(tmp);
        }
    }
    return record;
}

static bool package_files(inventory_t *inv, int parent, const char *digest, const char *pkg) {
    if (!component(pkg)) return true;
    if (excluded(yyjson_obj_get(inv->config,"exclude_packages"),pkg)) {
        inv->excluded++;
        return true;
    }
    int dir = beneath(parent,pkg,O_DIRECTORY);
    if (dir < 0) return true;
    inv->packages++;
    size_t length = 0;
    char *record = manifest_paths(inv, dir, &length);
    if (!record) {
        cbm_log_warn("headers.manifest_unavailable","package",pkg);
        close(dir);
        return false;
    }
    bool ok = true;
    CBMHashTable *seen = cbm_ht_create(64);
    if (!seen) {
        free(record);
        close(dir);
        return false;
    }
    for (const char *s = record + 128; s < record + 128 + length; s += strlen(s) + 1) {
        if (strncmp(s,"include/",8) ||
            strstr(s,"/../") || strstr(s,"//") || strstr(s,"/./") || strchr(s,'\\') ||
            !header(s+8) || excluded(yyjson_obj_get(inv->config,"exclude_include_paths"),s+8)) continue;
        char rel[CAP], path[CAP];
        int len = snprintf(rel,sizeof(rel),CBM_RELEASE_PREFIX "%s/%s/%s/%s",inv->platform,pkg,digest,s+8);
        if (len < 0 || len >= CAP || (inv->wanted && strcmp(inv->wanted,rel))) continue;
        if (snprintf(path,sizeof(path),"backing/%s",s) >= CAP) continue;
        if (cbm_ht_has(seen, s)) continue;
        cbm_ht_set(seen, s, inv);
        int fd = beneath(dir,path,0);
        struct stat st;
        if (fd < 0 || fstat(fd,&st) || !S_ISREG(st.st_mode)) {
            if (fd >= 0) close(fd);
            if (errno == EMFILE || errno == ENFILE) { ok=false; break; }
            inv->skipped++;
            continue;
        }
        if (inv->wanted) { inv->result=fd; break; }
        close(fd);
        char locator[CAP + 192];
        const char *root = yyjson_get_str(yyjson_obj_get(inv->config, "external_root"));
        int used = snprintf(locator, sizeof(locator), LOCATOR "%llu:%llu:%lld:%lld:%ld:%s/%s%s/%s/%s",
                            (unsigned long long)st.st_dev, (unsigned long long)st.st_ino,
                            (long long)st.st_size, (long long)st.st_ctim.tv_sec, st.st_ctim.tv_nsec,
                            root, PAYLOAD, digest, pkg, path);
        if (used < 0 || (size_t)used >= sizeof(locator) || !inv->sink(inv->data,rel,locator,&st)) {
            ok=false;
            break;
        }
        inv->accepted++;
        inv->bytes += st.st_size;
    }
    cbm_ht_free(seen);
    free(record);
    close(dir);
    return ok;
}

static bool scan(inventory_t *inv) {
    const char *root = yyjson_get_str(yyjson_obj_get(inv->config,"external_root"));
    inv->platform = yyjson_get_str(yyjson_obj_get(inv->config,"platform"));
    const char *allowed = getenv("CBM_ALLOWED_ROOT");
    if (!root || *root!='/' || !component(inv->platform) ||
        (allowed && *allowed && !cbm_path_within_root(allowed,root))) return false;
    int fs = open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (fs < 0) return false;
    int fd = beneath(fs,root+1,O_DIRECTORY);
    close(fs);
    if (fd < 0) return false;
    /* Membership only. Never read source through a workspace link. */
    const char *active=yyjson_get_str(yyjson_obj_get(inv->config,"active_links"));
    int links=-1;
    if (active) {
        int base=open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if (*active=='/' && base>=0 && (!allowed || !*allowed || cbm_path_within_root(allowed,active)))
            links=beneath(base,active+1,O_DIRECTORY);
        if (base>=0) close(base);
        if (links<0) {close(fd);return false;}
    }
    DIR *d = fdopendir(fd);
    if (!d) {if (links>=0) close(links); close(fd); return false;}
    bool ok=true;
    struct dirent *e;
    while (ok && inv->result<0 && (e=readdir(d))) {
        if (strncmp(e->d_name,PAYLOAD,sizeof(PAYLOAD)-1)) continue;
        const char *digest=e->d_name+sizeof(PAYLOAD)-1;
        if (strlen(digest)!=64 || strspn(digest,"0123456789abcdef")!=64 ||
            (inv->wanted && !strstr(inv->wanted,digest))) continue;
        if (links>=0) {
            char actual[CAP],expected[CAP];
            ssize_t bytes=readlinkat(links,e->d_name,actual,sizeof(actual));
            int len=snprintf(expected,sizeof(expected),"%s/%s",root,e->d_name);
            if (len<0 || len>=CAP || bytes!=len || memcmp(expected,actual,(size_t)len)) continue;
        }
        int pfd=beneath(fd,e->d_name,O_DIRECTORY);
        if (pfd<0) continue;
        DIR *p=fdopendir(pfd);
        if (!p) {close(pfd);ok=false;break;}
        struct dirent *entry;
        while (ok && inv->result<0 && (entry=readdir(p)))
            ok=package_files(inv,pfd,digest,entry->d_name);
        closedir(p);
    }
    if (links>=0) close(links);
    closedir(d);
    return ok;
}

static bool inventory(const char *repo, inventory_t *inv) {
    char path[CAP], canonical[CAP];
    const char *cache=cbm_resolve_cache_dir();
    if (!cache || !realpath(repo,canonical) ||
        snprintf(path,sizeof(path),"%s/release-headers.json",cache)>=CAP) return false;
    int fd=open(path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if (fd<0 && errno==ENOENT) return true;
    yyjson_doc *doc=read_json(fd,true);
    if (!doc) return false;
    yyjson_val *sources=yyjson_obj_get(yyjson_doc_get_root(doc),canonical);
    bool ok=yyjson_is_obj(yyjson_doc_get_root(doc)) && (!sources || yyjson_is_arr(sources));
    /* Validate all sources before opening any packages. A platform is the
     * namespace for one approved output base, including potential lookups. */
    size_t index, total;
    yyjson_val *entry;
    yyjson_arr_foreach(sources, index, total, entry) {
        const char *platform = yyjson_get_str(yyjson_obj_get(entry, "platform"));
        if (!component(platform)) { ok=false; break; }
        for (size_t j=0; j<index; j++) {
            yyjson_val *other=yyjson_arr_get(sources,j);
            if (yyjson_equals_str(yyjson_obj_get(other,"platform"),platform)) ok=false;
        }
        const char *keys[]={"exclude_packages","exclude_include_paths"};
        for (size_t j=0; j<2; j++) {
            yyjson_val *patterns=yyjson_obj_get(entry,keys[j]);
            if (patterns && !yyjson_is_arr(patterns)) ok=false;
            size_t k, len;
            yyjson_val *pattern;
            yyjson_arr_foreach(patterns,k,len,pattern) {
                if (!yyjson_is_str(pattern)) ok=false;
            }
        }
        yyjson_val *links=yyjson_obj_get(entry,"active_links");
        if (links && !yyjson_is_str(links)) ok=false;
    }
    if (!ok) {
        cbm_log_warn("headers.invalid_config","repo",repo);
        yyjson_doc_free(doc);
        return false;
    }
    size_t i,n;
    yyjson_val *source;
    yyjson_arr_foreach(sources,i,n,source) {
        if (inv->boundary) {
            const char *root=yyjson_get_str(yyjson_obj_get(source,"external_root"));
            const char *links=yyjson_get_str(yyjson_obj_get(source,"active_links"));
            if (!root || !cbm_path_within_root(inv->boundary,root) ||
                (links && !cbm_path_within_root(inv->boundary,links))) ok=false;
            continue;
        }
        inv->config=source;
        if (!scan(inv)) {
            cbm_log_warn("headers.root_unavailable","repo",repo);
            ok=false;
            break;
        }
        if (inv->result>=0) break;
    }
    if (sources && !inv->wanted && !inv->boundary) {
        char stats[160];
        snprintf(stats,sizeof(stats),"packages=%d excluded=%d headers=%d bytes=%lld skipped=%d decoded=%d reused=%d",
                 inv->packages,inv->excluded,inv->accepted,(long long)inv->bytes,inv->skipped,inv->decoded,inv->reused);
        cbm_log_info("headers.inventory","counts",stats);
    }
    yyjson_doc_free(doc);
    return ok;
}

bool cbm_release_headers(const char *repo, cbm_header_sink sink, void *data) {
    inventory_t inv={.sink=sink,.data=data,.result=-1};
    return inventory(repo,&inv);
}

int cbm_release_open(const char *repo,const char *relative) {
    inventory_t inv={.wanted=relative,.result=-1};
    (void)inventory(repo,&inv);
    return inv.result;
}
#else
bool cbm_release_headers(const char *repo, cbm_header_sink sink, void *data) {
    (void)repo; (void)sink; (void)data; return true;
}
int cbm_release_open(const char *repo,const char *relative) {
    (void)repo; (void)relative; return -1;
}
#endif

#ifdef __linux__
/* Reopen only a discovery-issued locator. A replaced inode, changed content
 * (even with restored mtime), or a symlink in any component fails closed. */
static int checked_header(const char *path, struct stat *st) {
    unsigned long long dev, ino;
    long long size, sec;
    long ns;
    int pos = 0;
    if (sscanf(path, LOCATOR "%llu:%llu:%lld:%lld:%ld:%n", &dev, &ino, &size, &sec, &ns, &pos) != 5 ||
        !pos || path[pos] != '/') return -1;
    int fs = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fs < 0) return -1;
    int fd = beneath(fs, path + pos + 1, 0);
    close(fs);
    if (fd < 0) return -1;
    if (fstat(fd, st) || !S_ISREG(st->st_mode) || st->st_dev != dev || st->st_ino != ino ||
        st->st_size != size || st->st_ctim.tv_sec != sec || st->st_ctim.tv_nsec != ns) {
        close(fd);
        return -1;
    }
    return fd;
}
#endif

bool cbm_release_hash(const char *path, char out[65], int64_t *mtime, int64_t *size, int *rc) {
#ifdef __linux__
    if (!strncmp(path, CBM_RETAINED_HEADER, sizeof(CBM_RETAINED_HEADER)-1)) {
        long long stamp, bytes;
        *rc = -1;
        if (sscanf(path, CBM_RETAINED_HEADER "%lld:%lld:%64[0-9a-f]", &stamp, &bytes, out) == 3 &&
            strlen(out) == 64) {
            *mtime = stamp;
            *size = bytes;
            *rc = 0;
        }
        return true;
    }
    if (strncmp(path, LOCATOR, sizeof(LOCATOR)-1)) return false;
    *rc = -1;
    struct stat before, after;
    int fd = checked_header(path, &before);
    if (fd < 0) return true;
    cbm_sha256_ctx sha;
    cbm_sha256_init(&sha);
    unsigned char buf[65536], digest[32];
    ssize_t n;
    int64_t bytes = 0;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        cbm_sha256_update(&sha, buf, (size_t)n);
        bytes += n;
    }
    bool ok = !n && bytes == before.st_size && !fstat(fd, &after) &&
              before.st_ctim.tv_sec == after.st_ctim.tv_sec &&
              before.st_ctim.tv_nsec == after.st_ctim.tv_nsec;
    if (!close(fd) && ok) {
        cbm_sha256_final(&sha, digest);
        static const char hex[] = "0123456789abcdef";
        for (int i = 0; i < 32; i++) {
            out[i*2] = hex[digest[i] >> 4];
            out[i*2+1] = hex[digest[i] & 15];
        }
        out[64] = 0;
        *size = bytes;
        *mtime = (int64_t)before.st_mtim.tv_sec*1000000000 + before.st_mtim.tv_nsec;
        *rc = 0;
    }
    return true;
#else
    (void)path; (void)out; (void)mtime; (void)size; (void)rc;
    return false;
#endif
}

FILE *cbm_discovered_open(const char *path) {
    if (!strncmp(path, CBM_RETAINED_HEADER, sizeof(CBM_RETAINED_HEADER)-1)) return NULL;
#ifdef __linux__
    if (!strncmp(path, LOCATOR, sizeof(LOCATOR)-1)) {
        struct stat st;
        int fd = checked_header(path, &st);
        if (fd < 0) return NULL;
        FILE *file = fdopen(fd, "rb");
        if (!file) close(fd);
        return file;
    }
#endif
    return cbm_fopen(path, "rb");
}

int cbm_release_info(const char *path, cbm_path_info_t *info) {
#ifdef __linux__
    if (!strncmp(path, LOCATOR, sizeof(LOCATOR)-1)) {
        struct stat st;
        int fd = checked_header(path, &st);
        if (fd < 0) return -1;
        close(fd);
        *info=(cbm_path_info_t){.is_regular=true,.size=st.st_size,
            .mtime_ns=(int64_t)st.st_mtim.tv_sec*1000000000+st.st_mtim.tv_nsec};
        return 0;
    }
    if (!strncmp(path,"/proc/self/fd/",14) && path[14] &&
        !path[14+strspn(path+14,"0123456789")]) {
        struct stat st;
        if (fstat(atoi(path+14),&st) || !S_ISREG(st.st_mode)) return -1;
        *info=(cbm_path_info_t){.is_regular=true,.size=st.st_size,
            .mtime_ns=(int64_t)st.st_mtim.tv_sec*1000000000+st.st_mtim.tv_nsec};
        return 0;
    }
#endif
    return cbm_path_info_utf8(path,info);
}

bool cbm_release_allowed(const char *repo, const char *allowed) {
#ifdef __linux__
    if (repo && allowed && *allowed) {
        inventory_t inv={.boundary=allowed,.result=-1};
        return inventory(repo,&inv);
    }
#else
    (void)repo;
    (void)allowed;
#endif
    return true;
}
