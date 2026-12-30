#include "header_cache.h"

#ifdef __linux__
#include "foundation/compat_thread.h"
#include "foundation/sha256.h"
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <errno.h>

uint32_t cbm_header_pack(const TSTree *, unsigned char *, uint32_t);
TSTree *cbm_header_unpack(const TSLanguage *, uint32_t, unsigned char *, uint32_t);

enum { HEADER_STRIPES = 256, HEADER_RECORD_LIMIT = 48 * 1024 * 1024 };
struct CBMHeaderCache {
    int dir;
    cbm_mutex_t locks[HEADER_STRIPES];
    atomic_int hits, misses, corrupt, writes;
    atomic_llong space;
};
static CBM_TLS CBMHeaderCache *active_headers;

void cbm_header_cache_bind(CBMHeaderCache *cache) { active_headers = cache; }

/* A bounded cache, independent of the published store. Evict old entries at
 * the next full dispatch. Failed writes never affect indexing or publication. */
CBMHeaderCache *cbm_header_cache_open(const char *root) {
    const char *base = cbm_resolve_cache_dir();
    if (!base || !root) return NULL;
    char project[65], path[4096];
    cbm_sha256_hex(root, strlen(root), project);
    int n = snprintf(path, sizeof(path), "%s/header-syntax-v1-%s", base, project);
    if (n <= 0 || (size_t)n >= sizeof(path) || (mkdir(path, 0700) && errno != EEXIST)) return NULL;
    int fd = open(path, O_RDONLY|O_CLOEXEC|O_DIRECTORY|O_NOFOLLOW);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) || st.st_uid != geteuid() || (st.st_mode & 077)) { close(fd); return NULL; }
    CBMHeaderCache *c = calloc(1, sizeof(*c));
    if (!c) { close(fd); return NULL; }
    c->dir = fd;
    long long space = 4LL * 1024 * 1024 * 1024;
    int copy = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    DIR *d = copy < 0 ? NULL : fdopendir(copy);
    if (!d) { if (copy >= 0) close(copy); close(fd); free(c); return NULL; }
    struct dirent *e;
    time_t now = time(NULL);
    while ((e = readdir(d))) {
        if (strlen(e->d_name) != 64 || strspn(e->d_name, "0123456789abcdef") != 64) continue;
        if (fstatat(fd, e->d_name, &st, AT_SYMLINK_NOFOLLOW) || !S_ISREG(st.st_mode)) continue;
        if ((space < 0 || now - st.st_mtime > 30 * 86400) && !unlinkat(fd, e->d_name, 0)) continue;
        space -= st.st_blocks * 512;
    }
    closedir(d);
    atomic_init(&c->space, space);
    atomic_init(&c->hits, 0);
    atomic_init(&c->misses, 0);
    atomic_init(&c->writes, 0);
    atomic_init(&c->corrupt, 0);
    for (int i = 0; i < HEADER_STRIPES; i++) cbm_mutex_init(&c->locks[i]);
    return c;
}

void cbm_header_cache_close(CBMHeaderCache *c) {
    if (!c) return;
    for (int i = 0; i < HEADER_STRIPES; i++) cbm_mutex_destroy(&c->locks[i]);
    char stats[160];
    snprintf(stats, sizeof(stats), "hits=%d parses=%d writes=%d corrupt=%d",
             atomic_load(&c->hits), atomic_load(&c->misses),
             atomic_load(&c->writes), atomic_load(&c->corrupt));
    cbm_log_info("headers.cache", "counts", stats);
    close(c->dir);
    free(c);
}

static TSTree *load_syntax(CBMHeaderCache *c, const char *key, const TSLanguage *lang, uint32_t len) {
    int fd = openat(c->dir, key, O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if (fd < 0) return NULL;
    struct stat st;
    TSTree *tree = NULL;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
        !(st.st_mode & 077) && st.st_size > 128 && st.st_size <= HEADER_RECORD_LIMIT) {
        size_t n = (size_t)st.st_size;
        unsigned char *buf = malloc(n);
        if (buf && read(fd, buf, n) == st.st_size && !memcmp(buf + 64, key, 64)) {
            char hash[65];
            cbm_sha256_hex(buf+64, n-64, hash);
            if (!memcmp(buf, hash, 64))
                tree = cbm_header_unpack(lang, len, buf+128, (uint32_t)n-128);
        }
        free(buf);
    }
    close(fd);
    if (!tree) atomic_fetch_add(&c->corrupt, 1);
    return tree;
}

static void save_syntax(CBMHeaderCache *c, const char *key, const TSTree *tree, uint32_t len) {
    uint32_t cap = len > (HEADER_RECORD_LIMIT-4096)/32 ? HEADER_RECORD_LIMIT : 4096 + 32*len;
    unsigned char *buf = malloc(cap);
    if (!buf) return;
    uint32_t n = cbm_header_pack(tree, buf+128, cap-128);
    if (!n && cap < HEADER_RECORD_LIMIT) {
        /* Dense syntax can exceed the source-size estimate. Retry once within
         * the record limit, without invoking the grammar again. */
        unsigned char *larger = realloc(buf, HEADER_RECORD_LIMIT);
        if (larger) {
            buf = larger;
            n = cbm_header_pack(tree, buf+128, HEADER_RECORD_LIMIT-128);
        }
    }
    if (!n && getenv("CBM_PROFILE")) cbm_log_info("headers.cache_limit", "key", key);
    if (n && atomic_fetch_sub(&c->space, (n+128+4095)&~4095U) > 0) {
        char tmp[128], hash[65];
        memcpy(buf+64, key, 64);
        cbm_sha256_hex(buf+64, n+64, hash);
        memcpy(buf, hash, 64);
        snprintf(tmp, sizeof(tmp), ".%s.%ld", key, (long)getpid());
        int fd = openat(c->dir, tmp, O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW, 0600);
        if (fd >= 0) {
            bool ok = write(fd, buf, n+128) == (ssize_t)(n+128);
            if (close(fd) || !ok || renameat(c->dir, tmp, c->dir, key)) unlinkat(c->dir, tmp, 0);
            else atomic_fetch_add(&c->writes, 1);
        }
    }
    free(buf);
}
#else
void cbm_header_cache_bind(CBMHeaderCache *cache) { (void)cache; }
CBMHeaderCache *cbm_header_cache_open(const char *root) { (void)root; return NULL; }
void cbm_header_cache_close(CBMHeaderCache *cache) { (void)cache; }
#endif

/* Cache the exact input seen by the grammar, including the expanded pass.
 * Includes, definitions, diagnostics and binding are regenerated for each
 * virtual path. Locks elect one producer per key across the worker pool. */
static TSTree *header_parse(TSParser *parser, TSInput input, TSParseOptions opts) {
#ifdef __linux__
    CBMHeaderCache *c = active_headers;
    if (c) {
        const TSLanguage *lang = ts_parser_language(parser);
        const CBMStringInput *src = input.payload;
        uint32_t len = src->length + src->virtual_newline;
        char key[65], domain[128], raw[65];
        cbm_sha256_hex(src->string, src->length, raw);
        int n = snprintf(domain, sizeof(domain), "cpp-v1-%u-%u-%d-%d-%s",
                         ts_language_symbol_count(lang), ts_language_state_count(lang),
                         src->virtual_newline, src->has_nul, raw);
        cbm_sha256_hex(domain, (size_t)n, key);
        unsigned stripe = (unsigned)key[0] * 17 + (unsigned)key[1];
        cbm_mutex_t *lock = &c->locks[stripe % HEADER_STRIPES];
        cbm_mutex_lock(lock);
        TSTree *tree = load_syntax(c, key, lang, len);
        if (!tree) {
            atomic_fetch_add(&c->misses, 1);
            tree = ts_parser_parse_with_options(parser, NULL, input, opts);
            if (tree) save_syntax(c, key, tree, len);
            else if (getenv("CBM_PROFILE")) cbm_log_info("headers.parse_incomplete", "key", key);
        } else atomic_fetch_add(&c->hits, 1);
        cbm_mutex_unlock(lock);
        return tree;
    }
#endif
    return ts_parser_parse_with_options(parser, NULL, input, opts);
}
