# `.cbmignore` — Excluding Files from Indexing

`.cbmignore` is a project-specific ignore file that controls which files the
indexer sees. It uses gitignore-style syntax and is read from the **root of
the indexed directory** (`<repo>/.cbmignore`). Nested `.cbmignore` files in
subdirectories are not read.

It applies at **file discovery time** — the directory walk that selects files
for parsing. Every indexing path uses the same discovery: the initial
`index_repository`, manual re-indexing, and background auto-sync. A path
matched by `.cbmignore` never enters the graph. Changes to `.cbmignore` take
effect on the next (re-)index.

Unlike `.gitignore`, it has no effect on git itself — it only shapes what the
indexer sees. Commit it to share indexing excludes with your team, or list it
in `.gitignore` to keep personal excludes untracked.

To verify it works: directory subtrees skipped during discovery are reported
in the `index_repository` response under `excluded`
(`{"dirs": [up to 25 paths], "count": <total>, "truncated": <bool>}`).

## Syntax

One pattern per line. Blank lines are ignored, lines starting with `#` are
comments, and trailing whitespace is trimmed.

| Feature | Meaning |
|---|---|
| `*` | matches any run of characters, except `/` |
| `?` | matches exactly one character, except `/` |
| `**` | matches across directory boundaries (`**/name`, `dir/**`, `a/**/b`) when it is a whole path component; elsewhere (`src/**.c`) it acts like `*` |
| `[abc]`, `[a-z]` | character classes; `[!a-z]` / `[^a-z]` negate the class |
| trailing `/` | pattern matches **directories only** |
| `/` anywhere else | anchors the pattern to the repo root |
| no `/` in pattern | matches the file/directory name at **any depth** |
| `\` | takes the next character literally (`\#notes`, `\[draft\]`); `\ ` keeps a trailing space |
| leading `!` | negation — re-includes a previously matched path; the **last matching pattern wins** |

Examples:

```gitignore
# Generated protobuf output, anywhere in the tree
*.pb.go

# A specific top-level directory (leading / anchors to the repo root)
/third_party/

# Any directory named "snapshots", at any depth (trailing / = directories only)
snapshots/

# Everything under any fixtures directory
**/fixtures/**

# Anchored glob: generated clients for any single-character API version
/api/v?/generated/

# Character class: yearly log folders 2020-2029
/logs/202[0-9]/

# Ignore all YAML, but keep CI configs (negation — last match wins)
*.yaml
!ci.yaml
```

## Precedence

Discovery applies its filters in a fixed order. In general, the first layer
that rejects a path wins, except `.cbmignore` negations (layer 4) can un-skip
ordinary built-in skip directories from layer 1 and rescue paths from layer 5.
For directories:

1. **Built-in skip list** — `.git`, `node_modules`, `dist`, `target`,
   `vendor`, tool caches, etc. (60+ names; the fast/moderate index modes add
  more, e.g. `docs`, `examples`, `testdata`). Generated output whose
  folder name alone is too common to skip everywhere is matched by path
  suffix instead: Laravel's compiled Blade view cache
  `storage/framework/views/` (at any depth) is skipped even without
  Laravel's stock `.gitignore` there, while other `views/` folders stay
  indexed. Two names need more than the name: a folder called `env` is
  skipped only when it is a Python environment (it holds `pyvenv.cfg`,
  `bin/activate`, `Scripts/activate` or `conda-meta/history`, matched by
  exact name), and `deployed/` is walked for its
  deployment and configuration files only. Kept there: Makefile, CMake,
  YAML, TOML, JSON, INI, Dockerfile, Properties, XML, JSON5, Jsonnet,
  Jinja2, Kustomize, Go templates, HCL (Terraform, OpenTofu, Packer), Bicep,
  Nix, Puppet, Pkl, `.env` files, and Bash, Zsh, Fish and PowerShell
  scripts. Skipped there: program source of every other language, SQL,
  Groovy, and package manifests (`package.json`, `go.mod`, `Cargo.toml`,
  `pyproject.toml`, `pom.xml`, ...). A large generated folder under this
  name costs what it costs under any other name; exclude one with a
  `.cbmignore` line such as `deploy/generated/`. A `.cbmignore` negation
  (for example `!target/` or `!deployed/`) can un-skip these directories, except the
  non-negatable safety core: `.git`, `node_modules`, `.worktrees`, and
  `.claude-worktrees`.
2. **Repository rules** — `<git-common-dir>/info/exclude` has lower priority
   than the root `.gitignore`. The root rules also apply outside a Git repo.
   Tracked files follow the same pattern decisions as untracked files, as
   with `git check-ignore --no-index`. This can remove previously indexed
   generated files on the next explicit index. Both `deploy/` and `coverage/`
   accept ordinary source files unless another rule excludes them.
3. **Nested `.gitignore` files** — picked up during the walk and matched
   relative to their own directory.
4. **`.cbmignore`** — a positive match skips the path; a negated match can
  un-skip built-in skip dirs from layer 1 (except the safety core) and can
  also rescue paths from layer 5.
5. **Git global excludes** — `core.excludesFile` from `~/.gitconfig` or the
   XDG git config (default `$XDG_CONFIG_HOME/git/ignore`); consulted only
   when the project is a git repo with a config.

For files, built-in suffix filters (`.png`, `.o`, `.db`, …; fast modes add
archives, media, lockfiles, `.min.js`, …) and fast-mode filename/substring
filters run **before** the ignore files, and a maximum-file-size cap runs
after them; none of these are overridable from `.cbmignore`. Symlinks are
always skipped.

## Negation (`!`) — current behavior

- **Within `.cbmignore`**: standard gitignore semantics. Patterns are
  evaluated top to bottom and the last matching pattern wins, so
  `!pattern` re-includes something an earlier line excluded.
- **Parent pruning** (same caveat as git): when a directory is excluded, the
  walk never descends into it — you cannot re-include a file whose parent
  directory is excluded. Negate the directory itself if you need its
  contents.
- **Across layers**: a `.cbmignore` negation overrides the **git global
  excludes** layer and can also un-skip ordinary built-in skip directories.
  Example: your `~/.config/git/ignore` ignores `*.sql`, but this project's
  SQL should be indexed — add `!*.sql` to `.cbmignore`. Negation still cannot
  override the safety core built-in dirs (`.git`, `node_modules`,
  `.worktrees`, `.claude-worktrees`), the repo `.gitignore`/`info/exclude`,
  nested `.gitignore` files, the built-in suffix/filename filters, or the
  size cap.

### Planned follow-up

- Auxiliary filesystem walkers will honor the same ignore predicate as
  discovery, so every code path sees an identical ignore decision
  (unification tracked in a follow-up issue).

## Downloaded Bazel release headers

On Linux with `openat2` and procfs, an explicit index can include downloaded
headers in the same project. No provider is enabled by default. To omit
in-tree recipes and patches, put just `/third_party/` in the root
`.cbmignore` if the Git rules already cover all other unwanted files.

Create `release-headers.json` in the user cache directory (the value of
`CBM_CACHE_DIR` or the default `~/.cache/codebase-memory-mcp`). Keep it outside
the checkout, owned by your account and mode 0600. Use canonical absolute
paths from the selected local Bazel output base. Replace the example
paths with real directories, with no intermediate symlinks. Never approve
a root solely because a workspace symlink points there.

```json
{
  "/home/user/projects/example": [
    {
      "platform": "linux-x86_64",
      "external_root": "/home/user/bazel-output/external",
      "active_links": "/home/user/bazel-output/execroot/_main/external",
      "exclude_packages": ["sysroot", "sysroot_*", "gcc", "gcc_*", "gcc-*", "libgcc", "binutils", "glibc", "linux_headers"],
      "exclude_include_paths": ["lib/gcc/*", "*/lib/gcc/*", "sysroot/*", "*/sysroot/*"]
    }
  ]
}
```

Each approved base needs a distinct platform ID. If `CBM_ALLOWED_ROOT`
is set it must cover the checkout and both directories. Review the package
directory names under `+release_packages+third_party_payload_<digest>`
before choosing exclusions. Patterns match whole, case-sensitive package
names or paths relative to `backing/include/`. A star can span slashes.
For example, `gcc_*` leaves `libccd_double` available.

Keep `active_links` to select only payloads with an exact absolute link to
the approved release directory. Omitting it admits **all cached versions**
in the base, which can be expensive. The indexer reads regular files listed
in each package's `release-files.json`. It never follows a header symlink,
runs Bazel or downloads a package. Supported suffixes are `.h`, `.H`, `.hh`,
`.hpp`, `.hxx`, `.inc`, `.inl`, `.ipp` and `.cuh`. Capitalized extensionless
Eigen headers are included. On Linux, discovery records file identity and
reopens each input under the approved root with symlink traversal disabled.
Open descriptors scale with concurrent readers. The provider leaves the
process file limits unchanged.

Run `index_repository` on the checkout after changing settings or downloads.
Extraction version 97 requires one rebuild of older indexes. Check
`headers.inventory` for selection, skipped entries and decoded or reused
manifest counts. Every explicit refresh checks current membership and file
freshness, even when a decoded manifest is reusable. If a configured root
or selected package manifest is unavailable or malformed, restore it and
retry. The prior published graph remains available. A valid empty selection
removes previously selected headers. To disable, remove the checkout key and
explicitly refresh. Restore an older binary only with a fresh compatible index.

Source-only watcher repairs can carry forward the last published header
inventory. They do not verify downloads. A broad rebuild requires live
discovery. Enabling the provider does not enable automatic indexing.

During a broad rebuild, Linux workers can reuse cached C++ syntax while
recomputing path-specific declarations, references and diagnostics. Check
`headers.cache` for hits, parser calls, writes and corrupt entries. With
`CBM_PROFILE=1`, `headers.cache_limit` and `headers.parse_incomplete` identify
uncached inputs by key. Missing, expired, invalid or oversized records require
parsing again. The project syntax cache targets 4 GiB and prunes entries
older than 30 days on open. It is disposable and separate from the graph.

Adding a C, C++, CUDA, RBUF or ordinary Python source can use incremental
repair. The planner checks for consumers of the new filename and declaration
names, including references that did not resolve in the old graph. An isolated
source with no external references can skip rebuilding the runtime registry.
Package controls, Python package initializers and stubs, unsupported languages,
complex declaration sets and overly broad dependency changes can still
require a full rebuild.

A full Linux build with release headers records a 4 MiB per-project Bloom
filter of header identifiers. The filter can rule out a header scan only when
its checksum and inventory digest match. A possible match, missing record or
corruption requires checking actual files. A watcher that needs to read a
retained header retries with live discovery. Check `incremental.header_terms`,
`incremental.closure_plan_done` and `incremental.done_delta` in worker logs.

Use paths returned by `search_graph` for `check_index_coverage` and qualified
names for `get_code_snippet`. The reserved path prefix is
`@bazel-headers/<platform>/<package>/<digest>/`. Source reads revalidate
the manifest and scope. Check content verification before relying on an
older index after cache changes. Watcher polls do not walk the output base.
