#pragma once
#include "foundation/compat_fs.h"
#include <stdbool.h>
#include <stddef.h>
#include <sys/stat.h>

#define CBM_RETAINED_HEADER ":cbm-retained:"
#define CBM_RELEASE_PREFIX "@bazel-headers/"
/* Locator strings are private to discovery and its pipeline consumers. */
/* Hash one checked release inode. Ordinary workspace files return false. */
bool cbm_release_hash(const char *path, char out[65], int64_t *mtime, int64_t *size, int *rc);
FILE *cbm_discovered_open(const char *path);
typedef bool (*cbm_header_sink)(void *, const char *, const char *, const struct stat *);
bool cbm_release_headers(const char *repo, cbm_header_sink sink, void *data);
int cbm_release_open(const char *repo, const char *relative);
int cbm_release_info(const char *path, cbm_path_info_t *info);
bool cbm_release_allowed(const char *repo, const char *allowed);
