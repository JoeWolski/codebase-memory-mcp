/* Optional negative lookup for source additions. Only the exact inventory
 * that produced this filter may use it. A hit, failure or stale record always
 * goes through the ordinary checked consumer scan. */
#include "pipeline/pipeline_internal.h"
#include "discover/release_headers.h"
#include "foundation/sha256.h"
#include "foundation/workspace.h"
#include "foundation/hash_table.h"
#include <stdlib.h>
#include <string.h>

#ifdef __linux__
#include <fcntl.h>
#include <unistd.h>

typedef struct {
    char checksum[64];
    unsigned char inventory[32];
    unsigned char bits[4 * 1024 * 1024];
} header_terms_t;

static bool header_path(const char *path) {
    return !strncmp(path, CBM_RELEASE_PREFIX, sizeof(CBM_RELEASE_PREFIX)-1);
}

static bool term_path(const char *root, char path[4096]) {
    const char *dir = cbm_resolve_cache_dir();
    if (!dir || !root) return false;
    char key[65];
    cbm_sha256_hex(root, strlen(root), key);
    int n = snprintf(path, 4096, "%s/header-terms-v1-%s", dir, key);
    return n > 0 && n < 4096;
}

static int inventory_key(const cbm_file_hash_t *rows, int count, unsigned char key[32]) {
    cbm_sha256_ctx sha;
    cbm_sha256_init(&sha);
    int headers = 0;
    for (int i = 0; i < count; i++) {
        if (!header_path(rows[i].rel_path)) continue;
        if (!rows[i].sha256 || strlen(rows[i].sha256) != 64) return 0;
        cbm_sha256_update(&sha, rows[i].sha256, 64);
        headers++;
    }
    cbm_sha256_final(&sha, key);
    return headers;
}

/* Names and the components of literal include paths use the same byte
 * tokenizer. False positives are harmless, including saturated filters. */
static bool term_byte(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_';
}

static bool term(header_terms_t *filter, uint64_t hash, bool insert) {
    uint32_t pos = (uint32_t)hash, stride = (uint32_t)(hash >> 32) | 1u;
    for (int i = 0; i < 5; i++, pos += stride) {
        unsigned char *slot = &filter->bits[(pos >> 3) % sizeof(filter->bits)];
        unsigned mask = 1u << (pos & 7);
        if (insert) *slot |= mask;
        else if (!(*slot & mask)) return false;
    }
    return true;
}

static bool tokens(header_terms_t *filter, const unsigned char *data, size_t n, bool insert) {
    bool found = false;
    for (size_t i = 0; i < n;) {
        if (!term_byte(data[i])) { i++; continue; }
        uint64_t h = UINT64_C(14695981039346656037);
        do { h = (h ^ data[i++]) * UINT64_C(1099511628211); }
        while (i < n && term_byte(data[i]));
        found = true;
        if (!term(filter, h, insert)) return false;
    }
    return found || insert;
}

static void checksum(header_terms_t *filter, char out[65]) {
    cbm_sha256_hex((unsigned char *)filter + 64, sizeof(*filter) - 64, out);
}
#endif

#ifdef __linux__
static void build_workspace_terms(const char *, const cbm_file_info_t *, int,
                                  const cbm_file_hash_t *, int);
#endif
void cbm_header_terms_build(const char *root, const cbm_file_info_t *files, int count,
                            const cbm_file_hash_t *rows, int total) {
#ifdef __linux__
    build_workspace_terms(root, files, count, rows, total);
    char path[4096], tmp[4128], hash[65];
    unsigned char key[32];
    int remaining = inventory_key(rows, total, key);
    if (!remaining || !term_path(root, path)) return;
    header_terms_t *filter = calloc(1, sizeof(*filter));
    CBMHashTable *by_path = cbm_ht_create((uint32_t)remaining);
    if (!filter || !by_path) goto done;
    memcpy(filter->inventory, key, sizeof(key));
    for (int i = 0; i < total; i++)
        if (header_path(rows[i].rel_path)) cbm_ht_set(by_path, rows[i].rel_path, (void *)&rows[i]);
    for (int i = 0; i < count; i++) {
        if (!header_path(files[i].rel_path)) continue;
        const cbm_file_hash_t *row = cbm_ht_get(by_path, files[i].rel_path);
        if (!row || row->size < 0 || row->size > 64 * 1024 * 1024) goto done;
        FILE *fp = cbm_discovered_open(files[i].path);
        if (!fp) goto done;
        size_t size = (size_t)row->size;
        unsigned char *data = malloc(size+1);
        bool ok = data && fread(data, 1, size+1, fp) == size && !ferror(fp);
        fclose(fp);
        if (ok) {
            cbm_sha256_hex(data, size, hash);
            ok = !strcmp(hash, row->sha256) && tokens(filter, data, size, true);
        }
        free(data);
        if (!ok) goto done;
        remaining--;
    }
    if (remaining) goto done;
    checksum(filter, hash);
    memcpy(filter->checksum, hash, 64);
    snprintf(tmp, sizeof(tmp), "%s.XXXXXX", path);
    int fd = mkstemp(tmp);
    if (fd >= 0) {
        bool ok = write(fd, filter, sizeof(*filter)) == sizeof(*filter);
        if (close(fd) || !ok || rename(tmp, path)) unlink(tmp);
    }
done:
    cbm_ht_free(by_path);
    free(filter);
#endif
}

bool cbm_header_terms_absent(const char *root, const cbm_file_hash_t *rows, int count,
                             const char *const *names, size_t n) {
#ifdef __linux__
    char path[4096], hash[65];
    unsigned char key[32];
    if (!inventory_key(rows, count, key) || !term_path(root, path)) return false;
    int fd = open(path, O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if (fd < 0) return false;
    struct stat st;
    header_terms_t *filter = malloc(sizeof(*filter));
    bool ok = filter && !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
              !(st.st_mode & 077) && st.st_size == sizeof(*filter) &&
              read(fd, filter, sizeof(*filter)) == sizeof(*filter) &&
              !memcmp(filter->inventory, key, sizeof(key));
    close(fd);
    if (ok) {
        checksum(filter, hash);
        ok = !memcmp(hash, filter->checksum, 64);
    }
    for (size_t i = 0; ok && i < n; i++)
        if (tokens(filter, (const unsigned char *)names[i], strlen(names[i]), false)) ok = false;
    free(filter);
    return ok;
#else
    return false;
#endif
}

/* Reverse postings for workspace names and literal filenames. Four-byte
 * windows preserve the substring semantics of addition_consumers, including
 * punctuation and non-ASCII bytes. Collisions only add candidate files.
 * Each block covers 64 content hashes, so a changed or unrecorded file
 * always takes the ordinary byte scan. */
#ifdef __linux__
typedef struct {
    char hashes[64][65];
    uint64_t postings[16384];
    char checksum[65];
} term_block_t;

static unsigned window_key(const unsigned char *p) {
    uint32_t word;
    memcpy(&word, p, sizeof(word));
    return (word * UINT32_C(2654435761)) >> 18;
}

static bool workspace_path(const char *root, char path[4128]) {
    char base[4096];
    if (!term_path(root, base)) return false;
    snprintf(path, 4128, "%s.workspace-v1", base);
    return true;
}

static bool flush_block(FILE *fp, term_block_t *block) {
    cbm_sha256_hex(block, offsetof(term_block_t, checksum), block->checksum);
    bool ok = fwrite(block, sizeof(*block), 1, fp) == 1;
    memset(block, 0, sizeof(*block));
    return ok;
}

static void build_workspace_terms(const char *root, const cbm_file_info_t *files, int count,
                                  const cbm_file_hash_t *rows, int total) {
    char path[4128], tmp[4160];
    if (!workspace_path(root, path)) return;
    snprintf(tmp, sizeof(tmp), "%s.XXXXXX", path);
    int fd = mkstemp(tmp);
    if (fd < 0) return;
    FILE *fp = fdopen(fd, "wb");
    if (!fp) { close(fd); unlink(tmp); return; }
    term_block_t *block = calloc(1, sizeof(*block));
    CBMHashTable *map = cbm_ht_create((uint32_t)total + 1);
    bool ok = block && map;
    for (int i = 0; ok && i < total; i++)
        if (!header_path(rows[i].rel_path)) cbm_ht_set(map, rows[i].rel_path, (void *)&rows[i]);
    unsigned bit = 0;
    for (int i = 0; ok && i < count; i++) {
        const cbm_file_hash_t *row = cbm_ht_get(map, files[i].rel_path);
        if (!row || row->size < 0 || row->size > 1024 * 1024 || !row->sha256) continue;
        FILE *in = cbm_discovered_open(files[i].path);
        if (!in) continue;
        size_t n = (size_t)row->size;
        unsigned char *data = malloc(n + 1);
        bool read_ok = data && fread(data, 1, n + 1, in) == n && !ferror(in);
        fclose(in);
        if (read_ok) {
            cbm_sha256_hex(data, n, block->hashes[bit]);
            if (!strcmp(block->hashes[bit], row->sha256)) {
                for (size_t j = 3; j < n; j++)
                    block->postings[window_key(data+j-3)] |= UINT64_C(1) << bit;
                if (++bit == 64) {
                    ok = flush_block(fp, block);
                    bit = 0;
                }
            } else block->hashes[bit][0] = 0;
        }
        free(data);
    }
    if (ok && bit) ok = flush_block(fp, block);
    if (fclose(fp) || !ok || rename(tmp, path)) unlink(tmp);
    free(block);
    cbm_ht_free(map);
}
#endif

void cbm_workspace_absent(const char *root, const char *const *names, size_t n,
                          const cbm_file_hash_t *rows, int total, CBMHashTable *absent) {
#ifdef __linux__
    char path[4128];
    if (!absent || !workspace_path(root, path)) return;
    for (size_t i = 0; i < n; i++) if (strlen(names[i]) < 4) return;
    int fd = open(path, O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if (fd < 0) return;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 077)) {
        close(fd);
        return;
    }
    FILE *fp = fdopen(fd, "rb");
    if (!fp) { close(fd); return; }
    CBMHashTable *hashes = cbm_ht_create((uint32_t)total + 1);
    term_block_t *block = malloc(sizeof(*block));
    for (int i = 0; hashes && i < total; i++)
        if (!header_path(rows[i].rel_path) && rows[i].sha256)
            cbm_ht_set(hashes, rows[i].sha256, (void *)rows[i].rel_path);
    while (hashes && block && fread(block, sizeof(*block), 1, fp) == 1) {
        char checksum_hex[65];
        cbm_sha256_hex(block, offsetof(term_block_t, checksum), checksum_hex);
        if (memcmp(block->checksum, checksum_hex, 65)) break;
        uint64_t possible = 0;
        for (size_t i = 0; i < n; i++) {
            uint64_t matches = UINT64_MAX;
            size_t len = strlen(names[i]);
            for (size_t j = 3; matches && j < len; j++)
                matches &= block->postings[window_key((const unsigned char *)names[i]+j-3)];
            possible |= matches;
        }
        for (unsigned j = 0; j < 64; j++) {
            if ((possible >> j) & 1 || block->hashes[j][64]) continue;
            const char *rel = cbm_ht_get(hashes, block->hashes[j]);
            if (rel) cbm_ht_set(absent, rel, (void *)rel);
        }
    }
    free(block);
    cbm_ht_free(hashes);
    fclose(fp);
#endif
}
