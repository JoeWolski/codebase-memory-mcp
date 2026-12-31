/* Private, rebuildable semantic model state. Full publications populate the
 * sealed staging store. Repairs use the same transaction as nodes and edges. */
#include "pipeline/model_cache.h"
#include "pipeline/pipeline_internal.h"
#include "store/store.h"
#include "sqlite3.h"
#include "foundation/log.h"
#include "foundation/mem_core.h"
#define XXH_INLINE_ALL
#include "xxhash/xxhash.h"
#include <limits.h>
#include <math.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#define MODEL_VERSION "cbm-semantic-5"
/* The volatile context vectors live on different SQLite pages from
 * occurrence streams. No position payload changes for a context-only edit. */
typedef struct {
    uint64_t revision;
    int df;
} occurrence_header_t;
/* Only pass one is durable. Pass two is reproducible from this vector,
 * the sampled positions and the ordered document token streams. */
typedef struct {
    uint64_t serial;
    int records, pair_rows, buckets[16][16];
    cbm_sem_config_t config;
    unsigned char generation[16];
} model_header_t;

static void model_free(cbm_model_cache_t *c) {
    sqlite3_finalize(c->token_reader);
    cbm_ht_free(c->inputs);
    for (cbm_rank_input_t *row = c->ranking, *next; row; row = next) {
        next = row->next;
        cbm_model_drop(row->permutation);
        cbm_model_drop(row->data);
        cbm_model_drop(row->key);
        cbm_model_drop(row);
    }
    for (int j = 0; j < c->projection.count; j++) {
        cbm_model_drop(c->projection.rows[j]);
    }
    cbm_ht_free(c->docs);
    cbm_ht_free(c->terms);
    cbm_model_drop(c->projection.rows);
    cbm_model_drop(c->projection.functions);
    for (cbm_model_doc_t *d = c->documents, *next; d; d = next) {
        next = d->next;
        free(d->pairs);
        cbm_model_drop(d->previous);
        cbm_model_drop(d->ids);
        cbm_model_drop(d->published);
        d->pairs = NULL;
        cbm_model_drop(d->tokens);
        cbm_model_drop(d->qn);
        cbm_model_drop(d);
    }
    for (cbm_model_term_t *t = c->vocabulary, *next; t; t = next) {
        next = t->next;
        cbm_model_drop(t->name);
        cbm_model_drop(t->file_postings);
        cbm_model_drop(t->postings);
        cbm_model_drop(t->state.positions);
        free(t->added);
        cbm_model_drop(t);
    }
    cbm_model_release(c);
    for (int i = 0; i < c->section_count; i++) free(c->sections[i]);
    free(c->sections);
    free(c->ordered);
    free(c->by_index);
    free(c->ordinal);
    free(c);
}

static cbm_model_cache_t *model_new(cbm_gbuf_t *gb, bool projection) {
    cbm_model_cache_t *c = calloc(1, sizeof(*c));
    if (!c) return NULL;
    c->docs = cbm_ht_create(1024);
    c->terms = cbm_ht_create(1024);
    c->inputs = cbm_ht_create(1024);
    if (!c->docs || !c->terms || !c->inputs) {
        model_free(c);
        return NULL;
    }
    cbm_gbuf_attach_model(gb, c, model_free, projection);
    return c;
}

cbm_model_cache_t *cbm_model_new(cbm_gbuf_t *gb) {
    return model_new(gb, false);
}

static cbm_model_doc_t *new_document(cbm_model_cache_t *c, const char *qn) {
    cbm_model_doc_t *d = cbm_model_alloc(c, sizeof(*d));
    if (!d) return NULL;
    d->next = c->documents;
    c->documents = d;
    d->qn = cbm_model_alloc(c, strlen(qn)+1);
    if (d->qn) strcpy(d->qn, qn);
    if (!d->qn) return NULL;
    cbm_ht_set(c->docs, d->qn, d);
    return cbm_ht_get(c->docs, qn) == d ? d : NULL;
}

static cbm_model_term_t *term_for(cbm_model_cache_t *c, const char *word) {
    cbm_model_term_t *t = cbm_ht_get(c->terms, word);
    if (t) return t;
    t = cbm_model_alloc(c, sizeof(*t));
    if (!t) return NULL;
    t->next = c->vocabulary;
    c->vocabulary = t;
    t->name = cbm_model_alloc(c, strlen(word)+1);
    if (t->name) strcpy(t->name, word);
    if (!t->name) return NULL;
    t->state.dirty = true;
    cbm_ht_set(c->terms, t->name, t);
    return cbm_ht_get(c->terms, word) == t ? t : NULL;
}

cbm_sem_term_state_t *cbm_model_term(void *ctx, const char *word) {
    cbm_model_term_t *t = term_for(ctx, word);
    return t ? &t->state : NULL;
}

static void mark_bands(cbm_model_cache_t *c, uint64_t sig) {
    for (int b = 0; b < 16; b++, sig >>= 4) c->changed_bands[b][sig & 15] = true;
}

static void adjust_bands(cbm_model_cache_t *c, uint64_t sig, int delta) {
    for (int b = 0; b < 16; b++, sig >>= 4) c->buckets[b][sig & 15] += delta;
}

void cbm_model_signature(cbm_model_cache_t *c, int index, uint64_t sig) {
    cbm_model_doc_t *d = c->ordered[index];
    if (d->dirty || d->signature != sig) {
        mark_bands(c, d->signature);
        mark_bands(c, sig);
    }
    if (d->signature != sig) {
        adjust_bands(c, d->signature, -1);
        adjust_bands(c, sig, 1);
        d->signature = sig;
        d->signature_changed = true;
    }
}

/* A section consumes the global symbol inventory and TF-IDF model, plus
 * local text, placement and references. Only narrow its scope after checking
 * both directions of the inventory diff. Capture every sibling for placement. */
static bool ranking_inputs(sqlite3 *db, cbm_model_cache_t *c) {
    const char *sql =
        "WITH inputs AS (SELECT * FROM old_inputs UNION ALL SELECT * FROM model_inputs),"
        " old AS (SELECT qualified_name,label,name,file_path FROM old_inputs"
        " WHERE label NOT IN ('Section','CALLS')),"
        " cur AS (SELECT qualified_name,label,name,file_path FROM model_inputs"
        " WHERE label NOT IN ('Section','CALLS'))"
        " SELECT NOT EXISTS(SELECT * FROM old EXCEPT SELECT * FROM cur)"
        " AND NOT EXISTS(SELECT * FROM cur EXCEPT SELECT * FROM old)"
        " AND NOT EXISTS(SELECT 1 FROM inputs WHERE label='Diagram')";
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return false;
    bool ok = sqlite3_step(st) == SQLITE_ROW;
    c->partial_docs = ok && sqlite3_column_int(st, 0);
    sqlite3_finalize(st);
    if (!ok || !c->partial_docs) return ok;
    sql = "SELECT qualified_name,count(*) OVER () FROM model_nodes WHERE label='Section'"
          " ORDER BY qualified_name";
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return false;
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        if (!c->sections) c->sections = calloc((size_t)sqlite3_column_int(st, 1), sizeof(char *));
        const char *qn = (const char *)sqlite3_column_text(st, 0);
        if (!qn || !c->sections || !(c->sections[c->section_count] = strdup(qn))) break;
        c->section_count++;
    }
    sqlite3_finalize(st);
    return rc == SQLITE_DONE;
}

/* Both ends of a call consume neighbour names. Include the former endpoints
 * for deleted edges as well as the current endpoints for newly resolved ones. */
static bool mark_inputs(sqlite3 *db, cbm_model_cache_t *c) {
    sqlite3_stmt *st = NULL;
    const char *affected =
        "CREATE TEMP TABLE model_dirty(qn TEXT PRIMARY KEY) WITHOUT ROWID;"
        "INSERT OR IGNORE INTO model_dirty SELECT qualified_name FROM old_inputs"
        " UNION ALL SELECT name FROM old_inputs WHERE label='CALLS'"
        " UNION ALL SELECT qualified_name FROM model_inputs"
        " UNION ALL SELECT name FROM model_inputs WHERE label='CALLS';"
        "CREATE TEMP TABLE model_calls(src INTEGER,dst INTEGER,PRIMARY KEY(src,dst)) WITHOUT ROWID;";
    if (sqlite3_exec(db, affected, NULL, NULL, NULL) != SQLITE_OK) return false;
    const char *sql = "SELECT qn FROM model_dirty";
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return false;
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        const char *qn = (const char *)sqlite3_column_text(st, 0);
        cbm_model_doc_t *d = qn ? cbm_ht_get(c->docs, qn) : NULL;
        if (d) d->dirty = true;
    }
    sqlite3_finalize(st);
    return rc == SQLITE_DONE;
}

/* Native fixed-width cache records are local to the index. Reject truncated
 * records before interpreting any offsets or using an old vector. */
/* Resolve keys before parallel ranking. Each section worker owns its two
 * rows exclusively. Missing optional inputs always cause fresh computation. */
cbm_rank_input_t *cbm_model_input(cbm_model_cache_t *c, char kind, const char *name) {
    if (!c || !name) return NULL;
    size_t bytes = strlen(name) + 2;
    char local[256], *key = bytes <= sizeof(local) ? local : malloc(bytes);
    if (!key) return NULL;
    key[0] = kind;
    memcpy(key+1, name, bytes-1);
    cbm_rank_input_t *r = cbm_ht_get(c->inputs, key);
    if (!r) {
        r = cbm_model_alloc(c, sizeof(*r));
        if (r && !(r->key = cbm_model_alloc(c, bytes))) { cbm_model_drop(r); r = NULL; }
        if (r) memcpy(r->key, key, bytes);
        if (r) {
            r->next = c->ranking;
            c->ranking = r;
            cbm_ht_set(c->inputs, r->key, r);
        }
    }
    if (key != local) free(key);
    if (r) r->live = true;
    return r;
}

bool cbm_model_replace(cbm_rank_input_t *r, const void *data, size_t len) {
    if (!r || len > INT_MAX || !len) return false;
    if (r->len == (int)len && !memcmp(data, r->data, len)) return true;
    if (r->len == (int)len) {
        memcpy(r->data, data, len);
        r->changed = true;
        return true;
    }
    char *copy = malloc(len);
    if (!copy) return false;
    memcpy(copy, data, len);
    cbm_model_drop(r->data);
    r->data = copy;
    r->len = (int)len;
    r->changed = true;
    return true;
}

static bool read_record(cbm_model_cache_t *c, sqlite3_stmt *st) {
    int kind = sqlite3_column_int(st, 0);
    const char *key = (const char *)sqlite3_column_text(st, 1);
    const void *data = sqlite3_column_blob(st, 2), *tail = sqlite3_column_blob(st, 3);
    int len = sqlite3_column_bytes(st, 2), n = sqlite3_column_bytes(st, 3);
    if (!key || !data || (n && !tail)) return false;
    uint64_t hash = XXH3_64bits_withSeed(tail, n, XXH3_64bits_withSeed(data, len, XXH3_64bits(key, strlen(key))));
    if (hash != (uint64_t)sqlite3_column_int64(st, 4)) return false;
    if (kind == 5 && *key) {
        cbm_rank_input_t *r = cbm_model_input(c, *key, key+1);
        if (!r || len <= 0 || !(r->data = cbm_model_alloc(c, len))) return false;
        memcpy(r->data, data, len);
        r->len = len;
        r->live = r->changed = false;
        return true;
    }
    if (kind == 4) {
        cbm_model_doc_t *d = cbm_ht_get(c->docs, key);
        if (!d || len > CBM_MODEL_CANDIDATE_LIMIT * (int)sizeof(cbm_model_pair_t) || len % sizeof(cbm_model_pair_t) || len <= 0) return false;
        d->previous = cbm_model_alloc(c, (size_t)len);
        if (!d->previous) return false;
        memcpy(d->previous, data, (size_t)len);
        d->pair_capacity = d->previous_pairs = len / (int)sizeof(*d->previous);
        for (int j = 0; j < d->previous_pairs; j++)
            if (d->previous[j].slot < 0 || d->previous[j].slot >= c->next_slot) return false;
        return true;
    }
    if (kind == 1 && len == sizeof(cbm_model_features_t)) {
        cbm_model_doc_t *d = new_document(c, key);
        if (!d) return false;
        memcpy(&d->features, data, sizeof(d->features));
        int count = 0;
        for (int i = 0; i < n; i++) count += ((const char *)tail)[i] == 0;
        if (count != d->features.count || count > CBM_SEM_MAX_TOKENS ||
            (n && ((const char *)tail)[n-1]) || d->features.slot < 0 ||
            d->features.slot >= INT_MAX-1) return false;
        /* The reverse index supplies numeric IDs for surviving documents.
         * Leave validated text in the pager until a consumer needs it. */
        d->bytes = n;
        if (d->features.slot >= c->next_slot) c->next_slot = d->features.slot + 1;
        c->previous_count++;

        return true;
    }
    if (kind == 6) {
        cbm_model_term_t *term = cbm_ht_get(c->terms,key);
        if (!term || term->context_loaded || len != sizeof(term->state.first)) return false;
        memcpy(&term->state.first, data, sizeof(term->state.first));
        term->state.replay = true;
        term->context_loaded = true;
        return true;
    }
    if (kind != 2 || len != sizeof(occurrence_header_t) || !n || n % sizeof(uint64_t)) return false;
    cbm_model_term_t *t = term_for(c, key);
    if (!t) return false;
    occurrence_header_t record;
    memcpy(&record, data, sizeof(record));
    t->state.df = record.df;
    t->state.dirty = false;
    t->state.revision = record.revision;
    t->state.occurrences = n / (int)sizeof(uint64_t);
    if (t->state.df <= 0 || t->state.df > t->state.occurrences) return false;
    t->pos_cap = t->state.occurrences;
    t->state.positions = cbm_model_alloc(c, (size_t)n);
    if (!t->state.positions) return false;
    memcpy(t->state.positions, tail, n);
    return true;
}

/* Only previous bucket membership is needed for incremental discovery.
 * Dense RI codes are evaluated from ordered tokens when scoring needs them.
 * A block covers 512 stable slots, independent of canonical function order. */
enum { SIGNATURES_PER_BLOCK = 512 };

static bool read_signatures(sqlite3 *db, const char *project, cbm_model_cache_t *c) {
    cbm_model_doc_t **slots = calloc((size_t)c->next_slot, sizeof(*slots));
    if (!slots) return false;
    for (cbm_model_doc_t *d = c->documents; d; d = d->next) slots[d->features.slot] = d;
    sqlite3_stmt *st = NULL;
    const char *sql = "SELECT key,data,digest FROM semantic_cache WHERE project=?1 AND kind=3 ORDER BY key";
    bool ok = sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK &&
              sqlite3_bind_text(st, 1, project, -1, SQLITE_STATIC) == SQLITE_OK;
    int offset = 0, rc = SQLITE_ERROR;
    while (ok && (rc = sqlite3_step(st)) == SQLITE_ROW) {
        const char *key = (const char *)sqlite3_column_text(st, 0);
        const unsigned char *data = sqlite3_column_blob(st, 1);
        int bytes = sqlite3_column_bytes(st, 1);
        char expected[16];
        snprintf(expected, sizeof(expected), "%010d", offset);
        int count = c->next_slot - offset;
        if (count > SIGNATURES_PER_BLOCK) count = SIGNATURES_PER_BLOCK;
        if (!key || strcmp(key, expected) || !data || count <= 0 ||
            bytes != (int)(count * sizeof(uint64_t))) break;
        uint64_t seed = XXH3_64bits_withSeed(data, bytes, XXH3_64bits(key, strlen(key)));
        if (XXH3_64bits_withSeed(NULL, 0, seed) != (uint64_t)sqlite3_column_int64(st, 2)) break;
        for (int i = 0; i < count; i++, offset++) {
            if (slots[offset]) memcpy(&slots[offset]->signature, data + i * sizeof(uint64_t),
                                      sizeof(uint64_t));
        }
    }
    sqlite3_finalize(st);
    free(slots);
    return ok && rc == SQLITE_DONE && offset == c->next_slot;
}

bool cbm_model_load(cbm_store_t *store, cbm_gbuf_t *gb, const char *project) {
    cbm_model_cache_t *c = model_new(gb, true);
    if (!c) return false;
    sqlite3 *db = cbm_store_get_db(store);
    if (sqlite3_table_column_metadata(db, NULL, "semantic_cache", NULL, NULL, NULL, NULL, NULL, NULL))
        return true;
    sqlite3_stmt *st = NULL;
    const char *meta = "SELECT key,data,digest FROM semantic_cache WHERE project=?1 AND kind=0";
    bool valid = sqlite3_prepare_v2(db, meta, -1, &st, NULL) == SQLITE_OK &&
                 sqlite3_bind_text(st, 1, project, -1, SQLITE_STATIC) == SQLITE_OK;
    int rc = valid ? sqlite3_step(st) : SQLITE_ERROR;
    if (rc == SQLITE_DONE) {
        sqlite3_finalize(st);
        return true;
    }
    model_header_t header;
    const char *version = rc == SQLITE_ROW ? (const char *)sqlite3_column_text(st, 0) : NULL;
    const void *data = version ? sqlite3_column_blob(st, 1) : NULL;
    valid = version && !strcmp(version, MODEL_VERSION) && data &&
            sqlite3_column_bytes(st, 1) == sizeof(header) &&
            (uint64_t)sqlite3_column_int64(st, 2) == XXH3_64bits(data, sizeof(header));
    if (valid) memcpy(&header, data, sizeof(header));
    sqlite3_finalize(st);
    if (!valid || header.records <= 0) return false;
    memcpy(c->buckets, header.buckets, sizeof(header.buckets));
    memcpy(c->previous_buckets, header.buckets, sizeof(header.buckets));
    if (!cbm_model_acquire(c, header.generation)) {
        const char *sql = "SELECT kind,key,data,tail,digest FROM semantic_cache NOT INDEXED"
                          " WHERE project=?1 AND kind IN (1,2)";
        valid = sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK &&
                sqlite3_bind_text(st, 1, project, -1, SQLITE_STATIC) == SQLITE_OK;
        while (valid && (rc = sqlite3_step(st)) == SQLITE_ROW) valid = read_record(c, st);
        sqlite3_finalize(st);
        if (!valid || rc != SQLITE_DONE || !read_signatures(db, project, c)) return false;
        sql = "SELECT 6,key,data,NULL,digest FROM semantic_context NOT INDEXED WHERE project=?1";
        valid = sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK &&
                sqlite3_bind_text(st, 1, project, -1, SQLITE_STATIC) == SQLITE_OK;
        while (valid && (rc = sqlite3_step(st)) == SQLITE_ROW) valid = read_record(c, st);
        sqlite3_finalize(st);
        if (!valid || rc != SQLITE_DONE) return false;
        for (cbm_model_term_t *t = c->vocabulary; t; t = t->next)
            if (!t->context_loaded) return false;
    }
    if (header.records != cbm_ht_count(c->docs) + cbm_ht_count(c->terms)) return false;
    c->serial = header.serial;
    c->config = header.config;
    if (!c->hit) {
        const char *pairs = "SELECT kind,key,data,tail,digest FROM semantic_cache WHERE project=?1 AND kind IN (4,5)";
        valid = sqlite3_prepare_v2(db, pairs, -1, &st, NULL) == SQLITE_OK &&
                sqlite3_bind_text(st, 1, project, -1, SQLITE_STATIC) == SQLITE_OK;
        int pair_rows = 0;
        while (valid && (rc = sqlite3_step(st)) == SQLITE_ROW) {
            pair_rows += sqlite3_column_int(st, 0) == 4;
            valid = read_record(c, st);
        }
        sqlite3_finalize(st);
        if (!valid || rc != SQLITE_DONE || pair_rows != header.pair_rows) return false;
    } else {
        int pairs = 0;
        for (cbm_model_doc_t *d = c->documents; d; d = d->next) pairs += d->previous_pairs > 0;
        if (pairs != header.pair_rows) return false;
    }
    if (sqlite3_prepare_v2(db, "SELECT tail FROM semantic_cache"
                               " WHERE project=?1 AND kind=1 AND key=?2",
                           -1, &c->token_reader, NULL) != SQLITE_OK ||
        sqlite3_bind_text(c->token_reader, 1, project, -1, SQLITE_TRANSIENT) != SQLITE_OK)
        return false;
    c->loaded = true;
    if (!mark_inputs(db, c) || !ranking_inputs(db, c)) return false;
    /* Unchanged documents already carry their sorted neighbour tokens and
     * API vector. Only fetch adjacency for the old/new impact set. */
    sqlite3_stmt *adj = NULL;
    const char *sql =
        "INSERT OR IGNORE INTO model_calls SELECT e.source_id,e.target_id"
        " FROM model_dirty d CROSS JOIN nodes n ON n.project=?1 AND n.qualified_name=d.qn"
        " CROSS JOIN edges e INDEXED BY idx_edges_source ON e.source_id=n.id AND e.type='CALLS'"
        " UNION ALL SELECT e.source_id,e.target_id"
        " FROM model_dirty d CROSS JOIN nodes n ON n.project=?1 AND n.qualified_name=d.qn"
        " CROSS JOIN edges e INDEXED BY idx_edges_target ON e.target_id=n.id AND e.type='CALLS'";
    bool ok = sqlite3_prepare_v2(db, sql, -1, &adj, NULL) == SQLITE_OK &&
              sqlite3_bind_text(adj, 1, project, -1, SQLITE_STATIC) == SQLITE_OK &&
              sqlite3_step(adj) == SQLITE_DONE;
    sqlite3_finalize(adj);
    return ok;
}

/* Hydrate only rows about to be replaced or removed. Batched indexing and
 * the diagnostic token dump also consume strings for retained documents.
 * The cursor sees the same transaction as read_record. A resident hit is
 * pinned by the model generation. No SQLite-owned pointer escapes a step. */
bool cbm_model_read_tokens(cbm_model_cache_t *c, bool all) {
    if (!c || !c->loaded) return true;
    sqlite3_stmt *st = c->token_reader;
    for (cbm_model_doc_t *d = c->documents; d; d = d->next) {
        if (d->tokens || !d->bytes || (!all && d->live && !d->dirty)) continue;
        if (sqlite3_bind_text(st, 2, d->qn, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
            sqlite3_step(st) != SQLITE_ROW) return false;
        const char *text = sqlite3_column_blob(st, 0);
        if (!text || sqlite3_column_bytes(st, 0) != d->bytes || text[d->bytes-1]) return false;
        int count = 0;
        for (int i = 0; i < d->bytes; i++) count += text[i] == 0;
        if (count != d->features.count) return false;
        d->tokens = cbm_model_alloc(c, (size_t)d->bytes + 1);
        if (!d->tokens) return false;
        memcpy(d->tokens, text, (size_t)d->bytes);
        if (sqlite3_reset(st) != SQLITE_OK) return false;
    }
    return true;
}

bool cbm_model_order(cbm_model_cache_t *c, const cbm_gbuf_node_t **nodes, int count) {
    c->count = count;
    c->old_slots = c->next_slot;
    if (count != c->previous_count) {
        c->partial_docs = false;
    }
    c->ordered = calloc((size_t)count, sizeof(*c->ordered));
    if (!c->ordered || count > INT_MAX - c->next_slot) return false;
    c->ordinal = calloc((size_t)c->next_slot + count, sizeof(int));
    if (!c->ordinal) return false;
    /* Reserve surviving slots before recycling holes from earlier updates. */
    for (int i = 0; i < count; i++) {
        cbm_model_doc_t *d = cbm_ht_get(c->docs, nodes[i]->qualified_name);
        if (!d) continue;
        if (c->ordinal[d->features.slot]) return false;
        c->ordinal[d->features.slot] = i + 1;
    }
    for (cbm_model_term_t *t = c->vocabulary; t; t = t->next) {
        for (int j = 0; j < t->state.occurrences; j++) {
            uint64_t pair = t->state.positions[j];
            if ((pair >> 32) >= (uint64_t)c->next_slot || (uint32_t)pair >= CBM_SEM_MAX_TOKENS)
                return false;
        }
    }
    int available = 0;
    for (int i = 0; i < count; i++) {
        const char *qn = nodes[i]->qualified_name;
        cbm_model_doc_t *d = cbm_ht_get(c->docs, qn);
        if (!d) {
            d = new_document(c, qn);
            if (!d) return false;
            d->dirty = true;
            c->partial_docs = false;
            while (available < c->next_slot && c->ordinal[available]) available++;
            d->features.slot = available++;
            if (available > c->next_slot) c->next_slot = available;
            adjust_bands(c, 0, 1);
        }
        d->live = true;
        c->ordered[i] = d;
        c->ordinal[d->features.slot] = i + 1;
    }
    if (!cbm_model_read_tokens(c, false)) return false;
    for (cbm_model_doc_t *d = c->documents; d; d = d->next) {
        if (!d->live) {
            mark_bands(c, d->signature);
            adjust_bands(c, d->signature, -1);
        }
        if (d->live && !d->dirty) continue;
        for (int i = 0; i < d->bytes; i += (int)strlen(d->tokens+i)+1) {
            cbm_model_term_t *t = cbm_ht_get(c->terms, d->tokens+i);
            if (!t) return false;
            t->state.dirty = true;
        }
    }
    return true;
}

/* The old list and the additions are each in qualified-name order. Slot
 * numbers can be recycled, so compare via current ordinals and discard the
 * old positions of every replaced document before merging. */
static bool merge_positions(cbm_model_cache_t *c, cbm_model_term_t *t) {
    cbm_sem_term_state_t *s = &t->state;
    s->ordinal = c->ordinal;
    if (!s->dirty) return true;
    if (s->occurrences > INT_MAX / (int)sizeof(uint64_t) - t->added_count) return false;
    uint64_t *out = malloc( ((size_t)s->occurrences + t->added_count + 1) * sizeof(*out));
    if (!out) return false;
    int next = 0, used = 0;
    for (int i = 0; i < s->occurrences; i++) {
        uint64_t entry = s->positions[i];
        int order = c->ordinal[entry >> 32];
        if (!order || c->ordered[order-1]->dirty) continue;
        while (next < t->added_count && c->ordinal[t->added[next] >> 32] < order)
            out[used++] = t->added[next++];
        out[used++] = entry;
    }
    while (next < t->added_count) out[used++] = t->added[next++];
    if (++c->serial == 0) { free(out); return false; }
    s->revision = c->serial;
    if (used > t->pos_cap) {
        int cap = used + (c->resident ? used/4 + 1 : 0);
        uint64_t *p = cbm_model_alloc(c, (size_t)cap * sizeof(*p));
        if (!p) { free(out); return false; }
        cbm_model_drop(s->positions);
        s->positions = p;
        t->pos_cap = cap;
    }
    if (used) memcpy(s->positions, out, (size_t)used * sizeof(*out));
    free(out);
    s->occurrences = used;
    free(t->added);
    t->added = NULL;
    t->added_count = t->added_cap = 0;
    return true;
}

/* A graph edit can revisit definitions without changing a single token.
 * Equal cardinality alone misses slot recycling. Require every former QN to
 * survive and compare the complete sequences of all revisited documents.
 * Canonical order, sampling and both context dependency sets then agree. */
static bool same_token_streams(const cbm_model_cache_t *c, char **tokens,
                               const size_t *offsets, const int *counts) {
    if (!c->loaded || c->count != c->previous_count) return false;
    for (const cbm_model_doc_t *d = c->documents; d; d = d->next) {
        if (!d->live) return false;
        if (!d->dirty) continue;
        int i = c->ordinal[d->features.slot] - 1;
        if (i < 0 || counts[i] != d->features.count) return false;
        const char *saved = d->tokens;
        for (int j = 0; j < counts[i]; j++) {
            const char *word = tokens[offsets[i] + j];
            if (strcmp(saved, word)) return false;
            saved += strlen(word) + 1;
        }
    }
    return true;
}

bool cbm_model_capture(cbm_model_cache_t *c, char **tokens, const size_t *offsets, const int *counts) {
    if (!tokens || !offsets) return false;
    if (same_token_streams(c, tokens, offsets, counts)) {
        /* Keep dirty document features and pair scoring independent of
         * corpus validity. No occurrence revision needs to advance. */
        for (int i = 0; i < c->count; i++)
            if (c->ordered[i]->dirty) c->ordered[i]->changed = true;
        for (cbm_model_term_t *t = c->vocabulary; t; t = t->next) {
            t->state.dirty = false;
            t->state.ordinal = c->ordinal;
        }
        return true;
    }
    for (int i = 0; i < c->count; i++) {
        cbm_model_doc_t *d = c->ordered[i];
        if (!d->dirty) continue;
        size_t bytes = 0;
        for (int j = 0; j < counts[i]; j++) bytes += strlen(tokens[offsets[i]+j])+1;
        if (bytes > INT_MAX) return false;
        size_t pos = 0;
        if (bytes != (size_t)d->bytes) c->partial_docs = false;
        for (int j = 0; c->partial_docs && j < counts[i]; j++) {
            const char *word = tokens[offsets[i]+j];
            size_t n = strlen(word)+1;
            if (memcmp(d->tokens+pos, word, n)) c->partial_docs = false;
            pos += n;
        }
        cbm_model_drop(d->tokens);
        d->tokens = cbm_model_alloc(c, bytes+1);
        if (!d->tokens) return false;
        d->bytes = (int)bytes;
        d->features.count = counts[i];
        d->changed = true;
        char *out = d->tokens;
        for (int j = 0; j < counts[i]; j++) {
            char *word = tokens[offsets[i]+j];
            size_t n = strlen(word)+1;
            memcpy(out, word, n);
            out += n;
            cbm_model_term_t *t = term_for(c, word);
            if (!t) return false;
            t->state.dirty = true;
            if (t->added_count == t->added_cap) {
                if (t->added_cap > INT_MAX / 2) return false;
                int cap = t->added_cap ? t->added_cap * 2 : 8;
                uint64_t *buf = realloc(t->added, (size_t)cap * sizeof(*buf));
                if (!buf) return false;
                t->added = buf;
                t->added_cap = cap;
            }
            t->added[t->added_count++] = ((uint64_t)d->features.slot << 32) | (uint32_t)j;
        }
    }
    for (cbm_model_term_t *t = c->vocabulary; t; t = t->next)
        if (!merge_positions(c, t)) return false;
    return true;
}

static int compare_first_occurrence(const void *a, const void *b) {
    uint64_t x = (*(cbm_model_term_t *const *)a)->first_position;
    uint64_t y = (*(cbm_model_term_t *const *)b)->first_position;
    return (x > y) - (x < y);
}

/* A clean corpus numbers terms by first appearance. Keep the term objects
 * stable, deriving only their generation-local indices from the first slot
 * and position. A shifted term patches its own occurrences, never a global
 * token-string lookup. Document frequency is the number of slot runs. */
bool cbm_model_bind_corpus(cbm_model_cache_t *c, cbm_sem_corpus_t *corpus, int *counts) {
    int **ids = cbm_alloc(CBM_MEM_CLASS_SEMANTIC, (size_t)c->count*sizeof(*ids));
    if (!ids) return false;
    if (!cbm_sem_corpus_bind(corpus, ids, counts, c->count)) {
        cbm_free(CBM_MEM_CLASS_SEMANTIC, ids);
        return false;
    }
    for (int i = 0; i < c->count; i++) {
        cbm_model_doc_t *doc = c->ordered[i];
        if (doc->id_capacity < counts[i]) {
            cbm_model_drop(doc->ids);
            doc->ids = cbm_model_alloc(c, (size_t)counts[i]*sizeof(int));
            if (!doc->ids) return false;
            doc->id_capacity = counts[i];
        }
        ids[i] = doc->ids;
    }
    c->by_index = calloc((size_t)cbm_ht_count(c->terms)+1,sizeof(*c->by_index));
    if (!c->by_index) return false;
    int n = 0;
    for (cbm_model_term_t *t = c->vocabulary; t; t = t->next) {
        t->exported = false;
        float old_idf = t->state.df > 0 ? logf((float)c->previous_count/(float)t->state.df) : 0.0F;
        t->was_exported = old_idf > CBM_MODEL_TOKEN_FLOOR;
        t->stored_idf = (int)(old_idf*1000);
        if (!t->state.occurrences) continue;
        uint64_t first = t->state.positions[0];
        t->first_position = ((uint64_t)c->ordinal[first>>32]<<32) | (uint32_t)first;
        c->by_index[n++] = t;
    }
    qsort(c->by_index, n, sizeof(*c->by_index), compare_first_occurrence);
    for (int index = 0; index < n; index++) {
        cbm_model_term_t *t = c->by_index[index];
        int df = t->state.df;
        if (!c->hit || t->state.dirty || t->index != index) {
            int previous = -1;
            df = 0;
            for (int k = 0; k < t->state.occurrences; k++) {
                uint64_t position = t->state.positions[k];
                int f = c->ordinal[position>>32]-1;
                if (f < 0 || (uint32_t)position >= (uint32_t)counts[f]) return false;
                ids[f][(uint32_t)position] = index;
                df += f != previous;
                previous = f;
            }
        }
        t->index = index;
        if (!cbm_sem_corpus_bind_term(corpus,t->name,index,df)) return false;
    }
    return true;
}

static bool write_record(sqlite3_stmt *st, int kind, const char *key, const void *data, int len,
                         const void *tail, int n) {
    bool ok = sqlite3_bind_int(st, 2, kind) == SQLITE_OK &&
              sqlite3_bind_text(st, 3, key, -1, SQLITE_TRANSIENT) == SQLITE_OK;
    if (data) {
        uint64_t hash = XXH3_64bits_withSeed(tail, n, XXH3_64bits_withSeed(data, len, XXH3_64bits(key, strlen(key))));
        ok = ok && sqlite3_bind_blob(st, 4, data, len, SQLITE_TRANSIENT) == SQLITE_OK &&
             sqlite3_bind_blob(st, 5, tail, n, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_bind_int64(st, 6, (sqlite3_int64)hash) == SQLITE_OK;
    }
    return ok && sqlite3_step(st) == SQLITE_DONE && sqlite3_reset(st) == SQLITE_OK;
}

bool cbm_model_save(cbm_store_t *store, cbm_gbuf_t *gb, const char *project) {
    cbm_model_cache_t *c = gb ? cbm_gbuf_model(gb) : NULL;
    if (!c) return true;
    sqlite3 *db = cbm_store_get_db(store);
    const char *schema = "CREATE TABLE IF NOT EXISTS semantic_cache(project TEXT,kind INTEGER,"
        "key TEXT,data BLOB,tail BLOB,digest INTEGER,PRIMARY KEY(project,kind,key));"
        "CREATE TABLE IF NOT EXISTS semantic_context(project TEXT,key TEXT,data BLOB,digest INTEGER,"
        "PRIMARY KEY(project,key));"
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_model_token ON token_vectors(project,token)";
    if (sqlite3_exec(db, schema, NULL, NULL, NULL) != SQLITE_OK) return false;
    sqlite3_stmt *put = NULL, *del = NULL;
    const char *remove = c->complete ?
        "DELETE FROM semantic_cache WHERE project=?1 AND kind=?2 AND key=?3" :
        "DELETE FROM semantic_cache WHERE project=?1";
    bool ok = sqlite3_prepare_v2(db, remove, -1, &del, NULL) == SQLITE_OK &&
              sqlite3_bind_text(del, 1, project, -1, SQLITE_STATIC) == SQLITE_OK;
    if (!c->complete) {
        ok = ok && sqlite3_step(del) == SQLITE_DONE;
        sqlite3_finalize(del);
        del = NULL;
        ok = ok && sqlite3_prepare_v2(db,"DELETE FROM semantic_context WHERE project=?1",-1,&del,NULL) == SQLITE_OK &&
             sqlite3_bind_text(del,1,project,-1,SQLITE_STATIC) == SQLITE_OK && sqlite3_step(del) == SQLITE_DONE;
        sqlite3_finalize(del);
        return ok;
    }
    ok = ok && sqlite3_prepare_v2(db, "INSERT INTO semantic_cache VALUES(?1,?2,?3,?4,?5,?6)"
                            " ON CONFLICT(project,kind,key) DO UPDATE SET data=excluded.data,"
                            " tail=excluded.tail,digest=excluded.digest"
                            " WHERE semantic_cache.data IS NOT excluded.data"
                            " OR semantic_cache.tail IS NOT excluded.tail"
                            " OR semantic_cache.digest IS NOT excluded.digest",
                                  -1, &put, NULL) == SQLITE_OK &&
         sqlite3_bind_text(put, 1, project, -1, SQLITE_STATIC) == SQLITE_OK;
    for (cbm_rank_input_t *r = c->ranking; ok && r; r = r->next) {
        if (!r->live && !c->partial_docs) ok = write_record(del, 5, r->key, NULL, 0, NULL, 0);
        else if (r->changed) ok = write_record(put, 5, r->key, r->data, r->len, NULL, 0);
    }
    /* Keep the volatile pair scores together on leaf pages. Interleaving
     * them with large, stable document records journals a page of untouched
     * features for almost every few score changes. Both runs are still
     * inside the same publication transaction. */
    int n = 0, pair_rows = 0;
    for (cbm_model_doc_t *d = c->documents; ok && d; d = d->next) {
        pair_rows += d->live && d->pair_count;
        if ((!d->live || !d->pair_count) && d->previous_pairs)
            ok = write_record(del, 4, d->qn, NULL, 0, NULL, 0);
        else if (d->live && d->pair_count &&
                 (d->pair_count != d->previous_pairs ||
                  memcmp(d->pairs, d->previous, d->pair_count * sizeof(*d->pairs))))
            ok = write_record(put, 4, d->qn, d->pairs,
                              (int)(d->pair_count * sizeof(*d->pairs)), NULL, 0);
    }
    for (cbm_model_doc_t *d = c->documents; ok && d; d = d->next) {
        if (!d->live) ok = write_record(del, 1, d->qn, NULL, 0, NULL, 0);
        else {
            n++;
            if (d->changed) ok = write_record(put, 1, d->qn, &d->features, sizeof(d->features),
                                              d->tokens, d->bytes);
        }
    }
    sqlite3_stmt *context = NULL, *remove_context = NULL;
    ok = ok && sqlite3_prepare_v2(db, "INSERT INTO semantic_context VALUES(?1,?3,?4,?6)"
        " ON CONFLICT(project,key) DO UPDATE SET data=excluded.data,digest=excluded.digest"
        " WHERE semantic_context.data IS NOT excluded.data",-1,&context,NULL) == SQLITE_OK &&
        sqlite3_prepare_v2(db,"DELETE FROM semantic_context WHERE project=?1 AND key=?3",
                           -1,&remove_context,NULL) == SQLITE_OK &&
        sqlite3_bind_text(context,1,project,-1,SQLITE_STATIC) == SQLITE_OK &&
        sqlite3_bind_text(remove_context,1,project,-1,SQLITE_STATIC) == SQLITE_OK;
    for (cbm_model_term_t *t = c->vocabulary; ok && t; t = t->next) {
        if (!t->state.live) {
            ok = write_record(del,2,t->name,NULL,0,NULL,0) &&
                 write_record(remove_context,6,t->name,NULL,0,NULL,0);
            continue;
        }
        n++;
        if (t->state.dirty) {
            occurrence_header_t state = {.revision=t->state.revision, .df=t->state.df};
            ok = write_record(put,2,t->name,&state,sizeof(state),t->state.positions,
                              t->state.occurrences*(int)sizeof(uint64_t));
        }
        if (ok && t->state.dirty)
            ok = write_record(context, 6, t->name, &t->state.first,
                              sizeof(t->state.first), NULL, 0);
    }
    sqlite3_finalize(context);
    sqlite3_finalize(remove_context);
    int slots = c->next_slot;
    while (slots && !c->ordinal[slots-1]) slots--;
    char key[16];
    for (int offset = 0; ok && offset < slots;) {
        uint64_t signatures[SIGNATURES_PER_BLOCK] = {0};
        int count = slots - offset;
        if (count > SIGNATURES_PER_BLOCK) count = SIGNATURES_PER_BLOCK;
        bool dirty = offset + count > c->old_slots ||
                     (offset + count == slots && slots != c->old_slots);
        for (int i = 0; i < count; i++) {
            int ordinal = c->ordinal[offset+i];
            if (!ordinal || c->ordered[ordinal-1]->dirty || c->ordered[ordinal-1]->signature_changed)
                dirty = true;
            if (ordinal) signatures[i] = c->ordered[ordinal-1]->signature;
        }
        snprintf(key, sizeof(key), "%010d", offset);
        if (dirty) ok = write_record(put, 3, key, signatures, (int)(count * sizeof(*signatures)), NULL, 0);
        offset += count;
    }
    sqlite3_stmt *prune = NULL;
    snprintf(key, sizeof(key), "%010d", slots);
    ok = ok && sqlite3_prepare_v2(db, "DELETE FROM semantic_cache WHERE project=?1 AND kind=3 AND key>=?2",
                                  -1, &prune, NULL) == SQLITE_OK &&
         sqlite3_bind_text(prune, 1, project, -1, SQLITE_STATIC) == SQLITE_OK &&
         sqlite3_bind_text(prune, 2, key, -1, SQLITE_STATIC) == SQLITE_OK &&
         sqlite3_step(prune) == SQLITE_DONE;
    sqlite3_finalize(prune);
    model_header_t header = {.serial=c->serial, .pair_rows=pair_rows, .records=n, .config=c->config};
    sqlite3_randomness(sizeof(header.generation), header.generation);
    memcpy(c->generation, header.generation, sizeof(c->generation));
    memcpy(header.buckets, c->buckets, sizeof(header.buckets));
    ok = ok && sqlite3_bind_int(put, 2, 0) == SQLITE_OK &&
         sqlite3_bind_text(put, 3, MODEL_VERSION, -1, SQLITE_STATIC) == SQLITE_OK &&
         sqlite3_bind_blob(put, 4, &header, sizeof(header), SQLITE_STATIC) == SQLITE_OK &&
         sqlite3_bind_null(put, 5) == SQLITE_OK &&
         sqlite3_bind_int64(put, 6, (sqlite3_int64)XXH3_64bits(&header, sizeof(header))) == SQLITE_OK &&
         sqlite3_step(put) == SQLITE_DONE;
    sqlite3_finalize(del);
    sqlite3_finalize(put);
    /* Workers generate candidate arrays and variable-sized ranking records
     * privately. Promote only after parallel processing has joined. */
    if (ok && c->resident && !c->overflow) {
        for (cbm_rank_input_t *row = c->ranking; row; row = row->next) {
            if (!row->changed || !row->len || cbm_model_shared(row->data)) continue;
            char *copy = cbm_model_alloc(c, row->len);
            if (!copy) { c->overflow = true; break; }
            memcpy(copy, row->data, row->len);
            free(row->data);
            row->data = copy;
        }
        for (cbm_model_doc_t *d = c->documents; !c->overflow && d; d = d->next) {
            if (!d->pair_count) continue;
            size_t bytes = (size_t)d->pair_count * sizeof(*d->pairs);
            if (d->pair_count > d->pair_capacity) {
                cbm_model_drop(d->previous);
                d->previous = cbm_model_alloc(c, bytes);
                if (!d->previous) { c->overflow = true; break; }
                d->pair_capacity = d->pair_count;
            }
            memcpy(d->previous, d->pairs, bytes);
        }
    }
    c->saved = ok;
    return ok;
}

/* Update posting lists only for terms in removed or new document sequences.
 * Terms with zero IDF are absent from sparse TF-IDF but must survive until
 * another document makes them informative again. */
bool cbm_model_postings(cbm_model_cache_t *c, cbm_sem_corpus_t *corpus, cbm_sem_func_t *funcs) {
    int size = cbm_sem_corpus_token_count(corpus);
    if (!c->by_index) c->by_index = calloc((size_t)size+1, sizeof(*c->by_index));
    if (!c->by_index) return false;
    int reused = 0, first = 0, second = 0, vectors = 0;
    for (int i = 0; i < size; i++) {
        const char *key = cbm_sem_corpus_token_at(corpus, i, NULL, NULL);
        cbm_model_term_t *t = cbm_ht_get(c->terms, key);
        if (!t || t->state.df < 1 || t->state.df > c->count) return false;
        c->by_index[i] = t;
        first += t->state.dirty;
        second += t->state.second;
        if (!t->state.dirty && t->postings) continue;
        if (t->post_cap < t->state.df) {
            cbm_model_drop(t->postings);
            t->post_cap = t->state.df + (c->resident ? t->state.df/4 : 0);
            t->postings = cbm_model_alloc(c, (size_t)t->post_cap * sizeof(int));
            if (!t->postings) return false;
        }
        int previous = -1, used = 0;
        for (int j = 0; j < t->state.occurrences; j++) {
            int slot = (int)(t->state.positions[j] >> 32);
            if (slot == previous) continue;
            if (used >= t->state.df || !c->ordinal[slot]) return false;
            t->postings[used++] = previous = slot;
        }
        if (used != t->state.df) return false;
    }
    for (int f = 0; f < c->count; f++) {
        reused += !c->ordered[f]->dirty;
        vectors += c->ordered[f]->reuse_vector;
    }
    char stats[160];
    snprintf(stats, sizeof(stats), "docs_%d_reused_%d_vectors_%d_terms_%d_first_%d_second_%d",
             c->count, reused, vectors, size, first, second);
    cbm_log_info("semantic.cache", "counts", stats);
    return true;
}
