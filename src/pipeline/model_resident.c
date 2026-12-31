/* A single, bounded slot owned by the Linux worker launcher. Children inherit
 * the same address range. Only one process may mutate it. Readers of the
 * published graph never consult this memory. */
#include "pipeline/model_cache.h"
#include "foundation/log.h"
#include "foundation/mem.h"
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#ifdef __linux__
#include <errno.h>
#include <signal.h>
#include <stdatomic.h>
#include <sys/mman.h>
#include <unistd.h>

typedef struct {
    _Atomic int owner;
    size_t capacity, used;
    unsigned char generation[16];
    cbm_model_doc_t *docs;
    cbm_model_term_t *terms;
    cbm_rank_input_t *ranking;
    cbm_projection_t projection;
    bool valid;
} resident_t;

static resident_t *slot;
enum { CONTROL_BYTES = 4096 };

void cbm_model_pool_init(void) {
    long pages = sysconf(_SC_PHYS_PAGES), size = sysconf(_SC_PAGESIZE);
    if (pages <= 0 || size <= 0 || sizeof(void *) < 8) return;
    uint64_t limit = (uint64_t)pages * size / 16;
    if (limit > (UINT64_C(4) << 30)) limit = UINT64_C(4) << 30;
    size_t budget = cbm_mem_budget();
    if (budget && limit > budget/8) limit = budget/8;
    if (limit < CONTROL_BYTES) return;
    void *region = mmap(NULL, limit, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (region == MAP_FAILED) return;
    slot = region;
    slot->capacity = limit;
    atomic_init(&slot->owner, 0);
}

static void discard(void) {
    slot->valid = false;
    if (slot->used > CONTROL_BYTES)
        (void)madvise((char *)slot + CONTROL_BYTES, slot->used - CONTROL_BYTES, MADV_REMOVE);
    slot->used = CONTROL_BYTES;
}

bool cbm_model_acquire(cbm_model_cache_t *c, const unsigned char *generation) {
    if (!slot) return false;
    int owner = atomic_load(&slot->owner);
    if (owner && (kill(owner, 0) == 0 || errno != ESRCH)) return false;
    if (!atomic_compare_exchange_strong(&slot->owner, &owner, (int)getpid())) return false;
    c->resident = true;
    if (owner || !slot->valid || memcmp(slot->generation, generation, 16)) {
        discard();
        cbm_log_info("semantic.resident", "status", "cold");
        return false;
    }
    /* Any crash before release leaves the slot unusable. The database
     * commit is the sole way a subsequent worker can see the new nonce. */
    slot->valid = false;
    c->hit = true;
    c->projection = slot->projection;
    c->ranking = slot->ranking;
    for (cbm_rank_input_t *row = c->ranking; row; row = row->next)
        cbm_ht_set(c->inputs, row->key, row);
    c->documents = slot->docs;
    c->vocabulary = slot->terms;
    for (cbm_model_doc_t *d = c->documents; d; d = d->next) {
        cbm_ht_set(c->docs, d->qn, d);
        c->previous_count++;
        if (d->features.slot >= c->next_slot) c->next_slot = d->features.slot + 1;
    }
    for (cbm_model_term_t *t = c->vocabulary; t; t = t->next)
        cbm_ht_set(c->terms, t->name, t);
    cbm_log_info("semantic.resident", "status", "hit");
    return true;
}

void *cbm_model_alloc(cbm_model_cache_t *c, size_t bytes) {
    if (c->resident && !c->overflow) {
        size_t pos = (slot->used + 15) & ~(size_t)15;
        if (pos <= slot->capacity && bytes <= slot->capacity - pos) {
            slot->used = pos + bytes;
            void *ptr = (char *)slot + pos;
            memset(ptr, 0, bytes);
            return ptr;
        }
        cbm_log_info("semantic.resident", "status", "capacity_exceeded");
        c->overflow = true;
    }
    return calloc(1, bytes);
}

bool cbm_model_shared(const void *ptr) {
    return slot && (uintptr_t)ptr - (uintptr_t)slot < slot->capacity;
}

void cbm_model_drop(void *ptr) {
    if (cbm_model_shared(ptr)) return;
    free(ptr);
}

void cbm_model_release(cbm_model_cache_t *c) {
    if (!c->resident) return;
    if (c->saved && !c->overflow) {
        slot->projection = c->projection;
        cbm_rank_input_t **ranking = &slot->ranking;
        for (cbm_rank_input_t *row = c->ranking; row; row = row->next) {
            if (!row->live && !c->partial_docs) continue;
            row->live = row->changed = false;
            *ranking = row;
            ranking = &row->next;
        }
        *ranking = NULL;
        cbm_model_doc_t **docs = &slot->docs;
        for (cbm_model_doc_t *d = c->documents; d; d = d->next) {
            if (!d->live) continue;
            d->dirty = d->live = d->changed = d->reuse_vector = d->signature_changed = false;
            d->previous_pairs = d->pair_count;
            d->pair_count = 0;
            d->rescore = d->changed_pairs = d->candidates_dirty = d->admission_dirty = false;
            *docs = d;
            docs = &d->next;
        }
        *docs = NULL;
        cbm_model_term_t **terms = &slot->terms;
        for (cbm_model_term_t *t = c->vocabulary; t; t = t->next) {
            if (!t->state.live) continue;
            t->state.dirty = t->state.live = t->state.changed = t->state.second = false;
            t->state.context_changed = false;
            t->state.ordinal = NULL;
            *terms = t;
            terms = &t->next;
        }
        *terms = NULL;
        memcpy(slot->generation, c->generation, 16);
        slot->valid = true;
    } else discard();
    atomic_store(&slot->owner, 0);
}
#else
bool cbm_model_shared(const void *ptr) { return false; }
void cbm_model_pool_init(void) {}
bool cbm_model_acquire(cbm_model_cache_t *c, const unsigned char *generation) { return false; }
void cbm_model_release(cbm_model_cache_t *c) {}
void *cbm_model_alloc(cbm_model_cache_t *c, size_t bytes) { return calloc(1, bytes); }
void cbm_model_drop(void *ptr) { free(ptr); }
#endif
