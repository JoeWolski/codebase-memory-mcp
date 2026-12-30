#pragma once

/* Scope a syntax cache to one dispatch. No dependency paths are stored. */
typedef struct CBMHeaderCache CBMHeaderCache;
CBMHeaderCache *cbm_header_cache_open(const char *root);
void cbm_header_cache_bind(CBMHeaderCache *cache);
void cbm_header_cache_close(CBMHeaderCache *cache);
