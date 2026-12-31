#ifndef CBM_MODEL_CACHE_H
#define CBM_MODEL_CACHE_H
#define CBM_MODEL_TOKEN_FLOOR 0.01F

#include "graph_buffer/graph_buffer.h"
#include "semantic/semantic.h"
#include "foundation/hash_table.h"

/* Stored without pointers. Slot numbers are private to a project generation,
 * independent of both SQLite node IDs and canonical scoring order. */
typedef struct {
    int slot;
    int count;
    cbm_rsq_code_t api, type, decorator;
    float profile[CBM_SEM_AST_PROFILE_DIMS];
    uint32_t minhash[CBM_SEM_MINHASH_K];
    bool has_minhash;
} cbm_model_features_t;

enum { CBM_MODEL_CANDIDATE_LIMIT = 200 };

typedef struct {
    int slot;
    float score;
    bool admitted;
} cbm_model_pair_t;

typedef struct cbm_model_doc {
    struct cbm_model_doc *next;
    char *qn, *tokens;
    int bytes;
    bool dirty, live, changed, reuse_vector, signature_changed;
    cbm_model_pair_t *pairs, *previous;
    int pair_count, previous_pairs, pair_capacity;
    int *ids;
    int id_capacity;
    unsigned char *published;
    bool have_bytes;
    bool rescore, changed_pairs, candidates_dirty, admission_dirty;
    uint64_t signature;
    cbm_model_features_t features;
} cbm_model_doc_t;

typedef struct cbm_model_term {
    struct cbm_model_term *next;
    char *name;
    cbm_sem_term_state_t state;
    int pos_cap, post_cap, index;
    uint64_t first_position;
    bool exported, was_exported, context_loaded;
    int stored_idf;
    int *postings;
    int *file_postings;
    int file_cap;
    uint64_t *added;
    int added_count, added_cap;
} cbm_model_term_t;

typedef struct cbm_rank_input {
    struct cbm_rank_input *next;
    char *key, *data;
    int *permutation;
    int permutation_len;
    int len;
    bool live, changed;
} cbm_rank_input_t;

typedef struct {
    cbm_gbuf_node_t **rows;
    const cbm_gbuf_node_t **functions;
    int count, capacity, num_functions, function_capacity;
    bool docs;
} cbm_projection_t;

typedef struct cbm_model_cache {
    cbm_projection_t projection;
    /* Worker-local cursor, never published in the resident slot. */
    struct sqlite3_stmt *token_reader;
    bool hit, write_failed;
    uint64_t serial;
    CBMHashTable *inputs;
    cbm_rank_input_t *ranking;
    CBMHashTable *docs, *terms;
    cbm_model_doc_t *documents, **ordered;
    cbm_model_term_t *vocabulary, **by_index;
    int *ordinal;
    int next_slot, previous_count, count, old_slots;
    bool loaded, complete, partial_docs, resident, overflow, saved;
    unsigned char generation[16];
    char **sections;
    int section_count;
    int buckets[16][16], previous_buckets[16][16];
    bool changed_bands[16][16];
    cbm_sem_config_t config;
    bool same_config;
} cbm_model_cache_t;

cbm_rank_input_t *cbm_model_input(cbm_model_cache_t *c, char kind, const char *name);
bool cbm_model_replace(cbm_rank_input_t *input, const void *data, size_t len);
void cbm_gbuf_borrow_model_node(cbm_gbuf_t *gb, cbm_gbuf_node_t *node);
void cbm_model_pool_init(void);
bool cbm_model_acquire(cbm_model_cache_t *c, const unsigned char *generation);
void cbm_model_release(cbm_model_cache_t *c);
void *cbm_model_alloc(cbm_model_cache_t *c, size_t bytes);
bool cbm_model_shared(const void *ptr);
void cbm_model_drop(void *ptr);
cbm_model_cache_t *cbm_model_new(cbm_gbuf_t *gb);
bool cbm_model_load(cbm_store_t *store, cbm_gbuf_t *gb, const char *project);
bool cbm_model_save(cbm_store_t *store, cbm_gbuf_t *gb, const char *project);
bool cbm_model_read_tokens(cbm_model_cache_t *cache, bool all);
bool cbm_model_order(cbm_model_cache_t *cache, const cbm_gbuf_node_t **nodes, int count);
bool cbm_model_bind_corpus(cbm_model_cache_t *c, cbm_sem_corpus_t *corpus, int *counts);
bool cbm_model_capture(cbm_model_cache_t *cache, char **tokens, const size_t *offsets,
                       const int *counts);
cbm_sem_term_state_t *cbm_model_term(void *ctx, const char *token);
bool cbm_model_postings(cbm_model_cache_t *c, cbm_sem_corpus_t *corpus, cbm_sem_func_t *funcs);
void cbm_model_signature(cbm_model_cache_t *cache, int index, uint64_t signature);
#endif
