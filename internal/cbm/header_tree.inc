/* Private to the pinned tree-sitter runtime. A read-only syntax cache is
 * enough for extraction and resolution. Never reuse a decoded tree for
 * incremental parsing (scanner state, recovery costs and lookahead are
 * deliberately absent). Preorder, unsigned varints, no native images. */
typedef struct {
    unsigned char *bytes;
    uint32_t pos, limit, remaining, nodes;
} HeaderStream;

static bool header_put(HeaderStream *s, uint32_t v) {
    do {
        if (s->pos == s->limit) return false;
        s->bytes[s->pos++] = (v & 127) | (v >= 128 ? 128 : 0);
        v >>= 7;
    } while (v);
    return true;
}

static bool header_get(HeaderStream *s, uint32_t *v) {
    *v = 0;
    for (unsigned shift = 0; shift <= 28 && s->pos < s->limit; shift += 7) {
        uint32_t b = s->bytes[s->pos++];
        if (shift == 28 && b > 15) return false;
        *v |= (b & 127) << shift;
        if (!(b & 128)) return true;
    }
    return false;
}

/* Generated initializers can be much deeper than the worker stack. Keep
 * transient traversal state on a bounded heap stack for both directions. */
enum { HEADER_MAX_DEPTH = 65536, HEADER_MAX_NODES = 3000000 };
typedef struct {
    Subtree node;
    uint32_t next;
} HeaderCursor;

static bool header_write_node(HeaderStream *s, Subtree t) {
    if (++s->nodes > HEADER_MAX_NODES) return false;
    uint32_t count = ts_subtree_child_count(t);
    uint32_t bits = ts_subtree_extra(t) | (ts_subtree_missing(t) << 1) |
                    (ts_subtree_is_keyword(t) << 2);
    if (!header_put(s, ts_subtree_symbol(t)) || !header_put(s, ts_subtree_parse_state(t)) ||
        !header_put(s, (count << 3) | bits)) return false;
    if (!count) {
        Length pad = ts_subtree_padding(t), size = ts_subtree_size(t);
        return header_put(s, pad.bytes) && header_put(s, pad.extent.row) &&
               (!pad.extent.row || header_put(s, pad.extent.column)) &&
               header_put(s, size.bytes) && header_put(s, size.extent.row) &&
               (!size.extent.row || header_put(s, size.extent.column));
    }
    return header_put(s, ts_subtree_production_id(t));
}

uint32_t cbm_header_pack(const TSTree *tree, unsigned char *buf, uint32_t capacity) {
    HeaderStream s = {.bytes = buf, .limit = capacity};
    HeaderCursor *stack = NULL;
    uint32_t depth = 0, cap = 0;
    Subtree node = tree->root;
    for (;;) {
        if (!header_write_node(&s, node)) break;
        if (ts_subtree_child_count(node)) {
            if (depth == cap) {
                if (cap == HEADER_MAX_DEPTH) break;
                cap = cap ? cap * 2 : 64;
                HeaderCursor *tmp = realloc(stack, cap * sizeof(*stack));
                if (!tmp) break;
                stack = tmp;
            }
            stack[depth++] = (HeaderCursor){node, 0};
        }
        while (depth && stack[depth-1].next == ts_subtree_child_count(stack[depth-1].node))
            depth--;
        if (!depth) { free(stack); return s.pos; }
        HeaderCursor *top = &stack[depth-1];
        node = ts_subtree_children(top->node)[top->next++];
    }
    free(stack);
    return 0;
}

static bool header_length_read(HeaderStream *s, Length *len) {
    if (!header_get(s, &len->bytes) || len->bytes > s->remaining ||
        !header_get(s, &len->extent.row) || len->extent.row > len->bytes) return false;
    s->remaining -= len->bytes;
    len->extent.column = len->bytes;
    return !len->extent.row ||
           (header_get(s, &len->extent.column) && len->extent.column <= len->bytes);
}

typedef struct {
    uint32_t sym, state, flags, prod, structural;
    SubtreeArray children;
} HeaderParent;

static bool header_unpack(HeaderStream *s, const TSLanguage *lang, SubtreePool *pool,
                          Subtree *out) {
    HeaderParent *stack = NULL;
    uint32_t depth = 0, cap = 0;
    for (;;) {
        uint32_t sym, state, flags;
        if (++s->nodes > HEADER_MAX_NODES || !header_get(s, &sym) ||
            (sym >= lang->symbol_count && sym != ts_builtin_sym_error &&
             sym != ts_builtin_sym_error_repeat) ||
            !header_get(s, &state) || (state >= lang->state_count && state != UINT16_MAX) ||
            !header_get(s, &flags)) break;
        uint32_t count = flags >> 3;
        if (count) {
            uint32_t prod;
            if (count > (s->limit - s->pos)/3 || count > HEADER_MAX_NODES - s->nodes ||
                !header_get(s, &prod) || prod >= lang->production_id_count ||
                (prod && !lang->alias_sequences)) break;
            if (depth == cap) {
                if (cap == HEADER_MAX_DEPTH) break;
                cap = cap ? cap * 2 : 64;
                HeaderParent *tmp = realloc(stack, cap * sizeof(*stack));
                if (!tmp) break;
                stack = tmp;
            }
            stack[depth++] = (HeaderParent){sym, state, flags, prod, 0, array_new()};
            continue;
        }
        Length pad, size;
        if (!header_length_read(s, &pad) || !header_length_read(s, &size)) break;
        MutableSubtree node = ts_subtree_to_mut_unsafe(ts_subtree_new_leaf(
            pool, sym, pad, size, 0, state, false, false, (flags & 4) != 0, lang));
        for (;;) {
            ts_subtree_set_extra(&node, (flags & 1) != 0);
            if (node.data.is_inline) node.data.is_missing = (flags & 2) != 0;
            else node.ptr->is_missing = (flags & 2) != 0;
            Subtree child = ts_subtree_from_mut(node);
            if (!depth) {
                *out = child;
                free(stack);
                return true;
            }
            HeaderParent *top = &stack[depth-1];
            array_push(&top->children, child);
            if (!ts_subtree_extra(child)) top->structural++;
            if (top->children.size < (top->flags >> 3)) break;
            if (top->prod && top->structural > lang->max_alias_sequence_length) goto fail;
            node = ts_subtree_new_node(top->sym, &top->children, top->prod, lang);
            node.ptr->parse_state = top->state;
            flags = top->flags;
            depth--;
        }
    }
fail:
    while (depth) {
        depth--;
        ts_subtree_array_delete(pool, &stack[depth].children);
    }
    free(stack);
    return false;
}

TSTree *cbm_header_unpack(const TSLanguage *lang, uint32_t len, unsigned char *buf, uint32_t n) {
    HeaderStream s = {.bytes = buf, .limit = n, .remaining = len};
    SubtreePool pool = ts_subtree_pool_new(0);
    Subtree root;
    TSTree *tree = NULL;
    if (header_unpack(&s, lang, &pool, &root)) {
        if (!s.remaining && s.pos == n)
            tree = ts_tree_new(root, lang, &DEFAULT_RANGE, 1);
        else ts_subtree_release(&pool, root);
    }
    ts_subtree_pool_delete(&pool);
    return tree;
}
