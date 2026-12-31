"""Exercise the Linux provider and logical graph against disposable inputs."""

import json
import os
import re
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


BINARY = Path(__file__).resolve().parents[1] / "build/c/codebase-memory-mcp"


@unittest.skipUnless(sys.platform == "linux", "Linux openat2 provider")
class ReleaseGraph(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.repo = self.root / "repo"
        self.external = self.root / "external"
        self.links = self.root / "links"
        self.project = str(self.repo).lstrip("/").replace("/", "-")
        for path in (self.repo, self.external, self.links):
            path.mkdir()
        self.write("BUILD.bazel", """
load("//tools:defs.bzl", rb = "rbuf_library")
rb(name="events", srcs=["events.rbuf"], deps=[":common"])
rb(name="common", srcs=["common.rbuf"])
cc_library(name="native", srcs=glob(["**/*.cc"], exclude=["skip.cc"]))
""")
        self.write("common.rbuf", "namespace app; schema Id { int32 value; }")
        self.write("events.rbuf", 'namespace app; include "common.rbuf"; schema Event { group 0 { Id id; } }')
        self.write("main.cc", '#include <public.h>\nint f() { return 0; }')
        self.write("skip.cc", "int unused;")
        self.write("sub/BUILD", "cc_library(name='other')")
        self.write("sub/test.cc", "int sub;")
        self.write("deploy/main.py", "print(1)")
        self.write("av/planning/coverage/source.cc", "int plan;")
        self.write(".gitignore", "output/\n*.gen.cc\n!keep.gen.cc\n")
        self.write("output/drop.cc", "int drop;")
        self.write("keep.gen.cc", "int keep;")
        self.write("drop.gen.cc", "int drop;")
        self.write("@bazel-headers/fake.cc", "int fake;")
        self.write("nested/.gitignore", "!local.gen.cc\n")
        self.write("nested/local.gen.cc", "int keep;")
        subprocess.run(["git", "init", "-q"], cwd=self.repo, check=True)
        subprocess.run(["git", "add", "-f", "."], cwd=self.repo, check=True)
        self.header = self.package("zlib", "a", "public.h")
        self.package("sysroot_x86", "b", "sys.h")
        self.package("gcc", "c", "gcc.h")
        unrelated = self.package("libccd_double", "d", "ccd.h")
        # A shared field name in an unrelated Doxygen reference must not
        # turn a digest-only move into a reparse of the other package.
        unrelated.write_text("/** @ref Other.id */\nstruct Ccd { double x; };\n")
        self.package("unselected", "e", "unused.h", selected=False)
        unsafe = self.package("unsafe", "f", "escape.h")
        unsafe.unlink()
        unsafe.symlink_to(self.repo / "main.cc")

    def write(self, name, text):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def package(self, package, digit, filename, selected=True):
        payload = self.external / ("+release_packages+third_party_payload_" + digit * 64)
        if selected:
            (self.links / payload.name).symlink_to(payload)
        pkg = payload / package
        header = pkg / "backing/include" / filename
        header.parent.mkdir(parents=True)
        header.write_text(f"struct {package}Type {{ int id; }};\n")
        rows = [{"kind": "file", "path": "include/" + filename},
                {"kind": "file", "path": "include/../../outside.h"}]
        (pkg / "release-files.json").write_text(json.dumps({"files": rows}))
        return header

    def command(self, tag, *args, allowed=None):
        cache = self.root / tag
        cache.mkdir(mode=0o700, exist_ok=True)
        config = cache / "release-headers.json"
        config.write_text(json.dumps({str(self.repo): [{
            "platform": "test", "external_root": str(self.external),
            "active_links": str(self.links), "exclude_packages": ["gcc", "sysroot_*"],
        }]}))
        config.chmod(0o600)
        env = dict(os.environ, CBM_CACHE_DIR=str(cache), CBM_RUNTIME_DIR=str(cache), CBM_PROFILE="1")
        if allowed:
            env["CBM_ALLOWED_ROOT"] = str(allowed)
        command = [BINARY, "cli", *args]
        if getattr(self, "limit_fds", False):
            command = ["prlimit", "--nofile=1024:1024", "--", *command]
        return subprocess.run(command, env=env, cwd=self.repo,
                              capture_output=True, text=True, timeout=90)

    def graph(self, tag):
        result = self.command(tag, "index_repository", "--repo-path", str(self.repo))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "indexed")
        db = self.root / tag / (self.project + ".db")
        with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as connection:
            nodes = set(connection.execute(
                "SELECT label, name, file_path, qualified_name FROM nodes"))
            edges = set(connection.execute(
                "SELECT a.name, e.type, b.name FROM edges e JOIN nodes a ON a.id=e.source_id "
                "JOIN nodes b ON b.id=e.target_id WHERE e.type GLOB 'BAZEL_*' OR e.type GLOB 'RBUF_*' "
                "OR (e.type='IMPORTS' AND b.file_path LIKE '@bazel-headers/%')"))
        return nodes, edges

    def logical_graph(self, tag):
        from collections import Counter
        db = self.root / tag / (self.project + ".db")
        with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as connection:
            def canonical(row):
                return (*row[:-1], json.dumps(json.loads(row[-1]), sort_keys=True)) if row[-1] else row

            return [Counter(map(canonical, connection.execute(query)) if "properties" in query
                            else connection.execute(query)) for query in (
                "SELECT label,name,file_path,qualified_name,start_line,end_line,properties FROM nodes",
                "SELECT a.qualified_name,e.type,b.qualified_name,e.properties FROM edges e "
                "JOIN nodes a ON a.id=e.source_id JOIN nodes b ON b.id=e.target_id",
                "SELECT rel_path,kind,detail FROM index_coverage",
                "SELECT n.qualified_name,v.vector FROM node_vectors v LEFT JOIN nodes n ON n.id=v.node_id",
                "SELECT token,vector,idf FROM token_vectors",
                "SELECT section_qn,target_qn,rank,score,p,evidence FROM doc_link_candidates")]

    def test_semantic_model_matches_clean_at_each_generation(self):
        for i in range(12):
            self.write(f"calc{i}.cc", f"int calculate_total_{i}(int value) {{ return value + {i}; }}\n")
        self.write("readme.md", "# Calculate total\n\nUse calculate_total_1 to calculate total.\n")
        self.graph("model")
        # Candidate rows include pairs below the admission threshold. A
        # disagreement in the bucket layout used to silently drop them all.
        with sqlite3.connect(self.root / "model" / (self.project + ".db")) as conn:
            self.assertTrue(conn.execute("SELECT 1 FROM semantic_cache WHERE kind=4").fetchone())
        for i, body in enumerate(("return 1;", "return 2;", "return calculate_total_1(1);", None)):
            if body is None:
                (self.repo / "added.cc").unlink()
            else:
                self.write("added.cc", "int added_total() { " + body + " }\n")
            logs = self.root / "model/logs"
            before = set(logs.glob(".worker*"))
            self.graph("model")
            profile = "\n".join(p.read_text() for p in set(logs.glob(".worker*")) - before)
            self.assertIn("delta.semantic_model status=" + ("reused" if i == 1 else "refreshed"), profile)
            if i != 1:
                stats = re.search(r"docs_(\d+)_reused_(\d+)_vectors_(\d+)_terms_(\d+)"
                                  r"_first_(\d+)_second_(\d+)", profile)
                self.assertIsNotNone(stats)
                docs, reused, vectors, terms, first, second = map(int, stats.groups())
                self.assertGreaterEqual(reused, docs - 2)
                self.assertLess(first, terms)
                self.assertLess(second, terms)
                if i == 2:
                    self.assertGreater(vectors, 0)
            clean = f"full{i}"
            self.graph(clean)
            actual = self.logical_graph("model")
            self.assertTrue(actual[3] and actual[4])
            for observed, expected in zip(actual, self.logical_graph(clean)):
                self.assertEqual(observed, expected)


    def test_ranking_reuses_only_current_ordered_postings(self):
        self.write("app/engine.cc", "struct TravelRecord {}; int calculate_distance() { return 2; }")
        self.write("app/docs/guide.md", "# Calculate distance\n\n" +
                   "Use this function to calculate distance between two locations along a route "
                   "when a travel record is available for the current vehicle. Additional observations provide "
                   "detailed information about local conditions along this route.\n")
        self.graph("ranking")
        db = self.root / "ranking" / (self.project + ".db")
        with sqlite3.connect(db) as conn:
            kinds = {r[0] for r in conn.execute("SELECT substr(key,1,1) FROM semantic_cache WHERE kind=5")}
            self.assertTrue(set("FNSPC") <= kinds, kinds)
            rows = conn.execute("SELECT tail FROM semantic_cache WHERE kind=2")
            for (positions,) in rows:
                self.assertTrue(positions and len(positions) % 8 == 0)
        for i, source in enumerate(("int unrelated_symbol() { return 3; }",
                                    "int calculate_distance_again() { return 3; }", None,
                                    "int calculate_travel() { return 4; }")):
            if source is None:
                (self.repo / "probe.cc").unlink()
            else:
                self.write("probe.cc", source)
            self.graph("ranking")
            worker = max((self.root / "ranking/logs").glob(".worker*"), key=lambda p: p.stat().st_mtime_ns)
            self.assertIn("semantic.ranking reused=" + ("1" if i == 0 else "0"), worker.read_text())
            clean = f"ranking-clean{i}"
            self.graph(clean)
            self.assertEqual(self.logical_graph("ranking"), self.logical_graph(clean))

    def test_section_patch_preserves_other_rankings(self):
        for i in range(8):
            self.write(f"calc{i}.cc", f"int calculate_total_{i}(int value) {{ return value; }}\n")
        for name in ("first", "second"):
            self.write(name + ".md", "# Calculate total\n\nUse calculate_total_1 to calculate total.\n")
        self.graph("sections")
        self.write("first.md", "# Calculate total\n\nUse calculate_total_1 to calculate total twice.\n")
        self.graph("sections")
        worker = max((self.root / "sections/logs").glob(".worker*"), key=lambda p: p.stat().st_mtime_ns)
        self.assertIn("semantic.rank_patch sections=1 ", worker.read_text())
        self.graph("sections-clean")
        self.assertEqual(self.logical_graph("sections"), self.logical_graph("sections-clean"))

    def test_corrupt_cache_does_not_publish_stale_vectors(self):
        self.graph("damaged")
        db = self.root / "damaged" / (self.project + ".db")
        with sqlite3.connect(db) as conn:
            self.assertGreater(conn.execute("UPDATE semantic_cache SET digest=0 WHERE kind=1").rowcount, 0)
        self.write("new.cc", "int calculate_balance() { return 1; }\n")
        self.graph("damaged")
        self.graph("recovered")
        self.assertEqual(self.logical_graph("damaged"), self.logical_graph("recovered"))
        with sqlite3.connect(db) as conn:
            self.assertFalse(conn.execute("SELECT 1 FROM semantic_cache WHERE digest=0").fetchone())

    def test_first_pass_storage_survives_restart_and_rejects_bad_rows(self):
        self.graph("replay")
        db = self.root / "replay" / (self.project + ".db")
        for i, damage in enumerate((None, "data=substr(data,1,42)", "digest=0")):
            with sqlite3.connect(db) as conn:
                sizes = conn.execute("SELECT DISTINCT length(data) FROM semantic_context")
                self.assertEqual(list(sizes), [(768 * 4,)])
                if damage:
                    self.assertEqual(conn.execute(
                        f"UPDATE semantic_context SET {damage} WHERE rowid="
                        "(SELECT min(rowid) FROM semantic_context)").rowcount, 1)
            self.write("early.cc", f"int aardvark_{i}(int value) {{ return value; }}")
            self.graph("replay")
            self.graph(f"reference{i}")
            self.assertEqual(self.logical_graph("replay"), self.logical_graph(f"reference{i}"))

    def test_signature_blocks_recover_and_prune_across_slot_boundaries(self):
        self.write("zzzz_bulk.cc", "".join(
            f"int distance_{i}(int speed) {{ return speed * {i}; }}\n" for i in range(520)))
        self.graph("blocks")
        db = self.root / "blocks" / (self.project + ".db")
        with sqlite3.connect(db) as conn:
            rows = conn.execute("SELECT key,length(data) FROM semantic_cache "
                                "WHERE kind=3 ORDER BY key").fetchall()
            self.assertEqual([key for key, _ in rows], ["0000000000", "0000000512"])
            self.assertEqual(rows[0][1], 512 * 8)
            self.assertGreater(rows[1][1], 0)
            self.assertLess(rows[1][1], 512 * 8)
            conn.execute("UPDATE semantic_cache SET data=substr(data,1,7) "
                         "WHERE kind=3 AND key='0000000512'")
        self.write("ahead.cc", "int estimate_distance(int speed) { return speed; }")
        self.graph("blocks")
        self.graph("rebuilt")
        self.assertEqual(self.logical_graph("blocks"), self.logical_graph("rebuilt"))
        (self.repo / "zzzz_bulk.cc").unlink()
        self.graph("blocks")
        self.graph("pruned")
        self.assertEqual(self.logical_graph("blocks"), self.logical_graph("pruned"))
        with sqlite3.connect(db) as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM semantic_cache "
                                          "WHERE kind=3").fetchone(), (1,))

    def test_lazy_token_text_for_diagnostics_and_batched_repair(self):
        for i in range(16):
            self.write(f"speed{i}.cc", f"int speed_{i}(int distance) {{ return distance; }}")
        self.graph("lazy")
        for i, setting in enumerate(({"CBM_SEM_STATE_DUMP": str(self.root / "state")},
                                     {"CBM_SEM_BATCH": "4"})):
            self.write("early.cc", f"int aardvark_{i}(int duration) {{ return duration; }}")
            with patch.dict(os.environ, setting):
                self.graph("lazy")
                self.graph(f"fresh{i}")
            self.assertEqual(self.logical_graph("lazy"), self.logical_graph(f"fresh{i}"))

    def test_incompatible_model_version_rebuilds_on_repair(self):
        self.graph("legacy")
        db = self.root / "legacy" / (self.project + ".db")
        with sqlite3.connect(db) as conn:
            self.assertEqual(conn.execute(
                "UPDATE semantic_cache SET key='cbm-semantic-3' WHERE kind=0").rowcount, 1)
        self.write("new.cc", "int compute_duration(int seconds) { return seconds; }")
        self.graph("legacy")
        self.graph("current")
        self.assertEqual(self.logical_graph("legacy"), self.logical_graph("current"))
        with sqlite3.connect(db) as conn:
            self.assertEqual(conn.execute("SELECT key FROM semantic_cache WHERE kind=0").fetchall(),
                             [("cbm-semantic-5",)])

    def test_context_loss_reconstructs_vectors_and_occurrences(self):
        self.graph("context")
        db = self.root / "context" / (self.project + ".db")
        with sqlite3.connect(db) as conn:
            self.assertGreater(conn.execute("DELETE FROM semantic_context").rowcount, 0)
        self.write("earlier.cc", "int aardvark_count(int size) { return size; }")
        self.graph("context")
        self.graph("context-clean")
        self.assertEqual(self.logical_graph("context"), self.logical_graph("context-clean"))
        with sqlite3.connect(db) as conn:
            contexts = conn.execute("SELECT count(*) FROM semantic_context").fetchone()[0]
            self.assertGreater(contexts, 0)
            self.assertEqual(contexts, conn.execute(
                "SELECT count(*) FROM semantic_cache WHERE kind=2").fetchone()[0])

    def test_vector_delta_handles_identifier_replacement_and_slot_reuse(self):
        self.graph("slots")
        for i, text in enumerate(("int aardvark_length(int value) { return value; }",
                                  "int zebra_frequency(int frequency) { return frequency; }",
                                  None, "int altitude_distance(int distance) { return distance; }")):
            if text is None:
                (self.repo / "abc.cc").unlink()
            else:
                self.write("abc.cc", text)
            self.graph("slots")
            clean = f"slots-clean{i}"
            self.graph(clean)
            self.assertEqual(self.logical_graph("slots"), self.logical_graph(clean))
            with sqlite3.connect(self.root / "slots" / (self.project + ".db")) as conn:
                self.assertFalse(conn.execute(
                    "SELECT 1 FROM node_vectors v LEFT JOIN nodes n ON n.id=v.node_id "
                    "WHERE n.id IS NULL").fetchone())

    def test_missing_similarity_rows_force_reconstruction(self):
        for i in range(12):
            self.write(f"calc{i}.cc", f"int calculate_total_{i}(int value) {{ return value + {i}; }}\n")
        self.graph("pairs")
        db = self.root / "pairs" / (self.project + ".db")
        with sqlite3.connect(db) as conn:
            self.assertGreater(conn.execute("DELETE FROM semantic_cache WHERE kind=4").rowcount, 0)
        self.write("probe.cc", "int unrelated_symbol() { return 3; }")
        self.graph("pairs")
        self.graph("pairs-clean")
        self.assertEqual(self.logical_graph("pairs"), self.logical_graph("pairs-clean"))
        with sqlite3.connect(db) as conn:
            self.assertTrue(conn.execute("SELECT 1 FROM semantic_cache WHERE kind=4").fetchone())

    def test_similarity_bucket_cutoff_and_displacement(self):
        # Identical bodies land in the same 32 buckets. The 201st member
        # suppresses each bucket. Removing it must restore capped neighbours.
        body = ("(int n) { int sum = 0; for (int i=0; i<n; ++i) { "
                "if (i%2) sum += i*i; else sum -= i; } return sum; }\n")
        self.write("copies.cc", "".join(f"int copy_{i:03}" + body for i in range(2, 200)))
        self.write("alpha.cc", "int copy_000" + body)
        self.write("bravo.cc", "int copy_001" + body)
        self.graph("copies")
        def pairs(tag):
            with sqlite3.connect(self.root / tag / (self.project + ".db")) as conn:
                return set(conn.execute(
                    "SELECT a.name,b.name FROM edges e JOIN nodes a ON a.id=e.source_id "
                    "JOIN nodes b ON b.id=e.target_id WHERE e.type='SIMILAR_TO' "
                    "AND a.name LIKE 'copy_%' AND b.name LIKE 'copy_%'"))
        original = pairs("copies")
        self.assertTrue(original)
        self.write("another.cc", "int copy_extra" + body)
        self.graph("copies")
        self.assertFalse(pairs("copies"))
        (self.repo / "another.cc").unlink()
        self.graph("copies")
        self.assertEqual(original, pairs("copies"))
        (self.repo / "bravo.cc").unlink()
        self.graph("copies")
        self.graph("copies-clean")
        self.assertEqual(pairs("copies-clean"), pairs("copies"))
        self.assertTrue(pairs("copies") - original)

    def test_cooccurrence_sampling_stride_changes_in_both_directions(self):
        def example(i):
            return ("/** " + "strideprobe " * 16 + f"item{i} */\n"
                    f"int example_{i}(int size) {{ return size; }}\n")

        self.write("many.cc", "".join(map(example, range(63))))
        self.graph("stride")
        original = self.logical_graph("stride")
        db = self.root / "stride" / (self.project + ".db")

        def occurrences():
            with sqlite3.connect(db) as conn:
                rows = conn.execute("SELECT tail FROM semantic_cache WHERE kind=1")
                return sum(tokens.count(b"strideprobe\0") for tokens, in rows)

        # The sampler takes every occurrence below 2 * CBM_SEM_MAX_OCCUR.
        self.assertEqual(occurrences(), 1008)
        self.write("extra.cc", example(63))
        self.graph("stride")
        self.assertEqual(occurrences(), 1024)
        self.graph("stride-clean")
        self.assertEqual(self.logical_graph("stride"), self.logical_graph("stride-clean"))
        (self.repo / "extra.cc").unlink()
        self.graph("stride")
        self.assertEqual(self.logical_graph("stride"), original)

    def test_batch_repair_invalidates_partial_cache(self):
        from unittest.mock import patch
        self.graph("batched")
        self.write("another.cc", "int compute_extra(int value) { return value + 1; }\n")
        with patch.dict(os.environ, CBM_SEM_BATCH="2"):
            self.graph("batched")
        self.graph("batch-reference")
        self.assertEqual(self.logical_graph("batched"), self.logical_graph("batch-reference"))
        db = self.root / "batched" / (self.project + ".db")
        with sqlite3.connect(db) as conn:
            self.assertFalse(conn.execute("SELECT 1 FROM semantic_cache").fetchone())
        (self.repo / "another.cc").unlink()
        self.graph("batched")
        self.graph("unbatched-reference")
        self.assertEqual(self.logical_graph("batched"), self.logical_graph("unbatched-reference"))
        with sqlite3.connect(db) as conn:
            self.assertTrue(conn.execute("SELECT 1 FROM semantic_cache WHERE kind=1").fetchone())

    def test_call_component_split_matches_clean(self):
        self.maxDiff = None
        self.write("flow.py", "def a():\n    b()\ndef b():\n    a()\ndef unrelated():\n    pass\n")
        self.graph("calls")
        for i, body in enumerate(("for x in range(5):\n        print(x)", "a()")):
            logs = self.root / "calls/logs"
            before = set(logs.glob(".worker*"))
            self.write("flow.py", "def a():\n    b()\ndef b():\n    " + body +
                       "\ndef unrelated():\n    pass\n")
            self.graph("calls")
            profile = "\n".join(p.read_text() for p in set(logs.glob(".worker*")) - before)
            self.assertIn("incremental.done_delta", profile)
            clean = f"flow{i}"
            self.graph(clean)
            for actual, expected in zip(self.logical_graph("calls"), self.logical_graph(clean)):
                self.assertEqual((actual - expected, expected - actual), ({}, {}))

    def test_schema_delta_matches_clean(self):
        self.graph("delta")
        original = (self.repo / "events.rbuf").read_text()
        for i, text in enumerate((original + "\nschema Extra { Id id; }", original)):
            self.write("events.rbuf", text)
            self.graph("delta")
            fresh = f"clean{i}"
            self.graph(fresh)
            for actual, expected in zip(self.logical_graph("delta"), self.logical_graph(fresh)):
                self.assertEqual((actual - expected, expected - actual), ({}, {}))

    def test_source_watcher_reuses_committed_headers(self):
        self.run_offline_watch(False)

    def test_new_source_watcher_reuses_committed_headers(self):
        self.run_offline_watch(True)

    def run_offline_watch(self, addition):
        self.graph("watch")
        cache = self.root / "watch"
        before = (self.repo / "events.rbuf").read_text()
        if addition:
            self.write("watch_new.cc", "struct NewWatchDeclaration {};\n")
        else:
            self.write("events.rbuf", before + "\nschema WatchUpdate { Id id; }")
        response = self.root / "response"
        response.touch(mode=0o600)
        with next((cache / "logs").glob(".worker-log*")).open() as worker:
            request = json.loads(worker.readline())
        fingerprint = request["build"]
        args = json.dumps(dict(json.loads(request["args"]), _cbm_index_origin="watcher"))
        env = dict(os.environ, CBM_CACHE_DIR=str(cache), CBM_RUNTIME_DIR=str(cache), CBM_PROFILE="1")
        self.external.rename(self.root / "offline")
        run = subprocess.run([BINARY, "cli", "--index-worker", "--index-worker-build", fingerprint,
                              "index_repository", args, "--response-out", response], cwd=self.repo,
                             capture_output=True, text=True, timeout=90, env=env)
        self.assertEqual(run.returncode, 0, run.stderr[-1200:])
        self.assertIn("source_only", run.stderr + run.stdout)
        self.assertIn("indexed", response.read_text())
        (self.root / "offline").rename(self.external)
        self.graph("clean-watch")
        self.assertEqual(self.logical_graph("watch"), self.logical_graph("clean-watch"))

    def test_broad_relink_reuses_syntax(self):
        self.header.write_text("#define VALUE 2\nconst char *built = __DATE__ \" \" __TIME__;\n"
                               "struct Thing { int id; };\n"
                               "inline int get(Thing t) { return t.id + VALUE; }\n")
        self.graph("relink")
        cache = self.root / "relink"
        logs = cache / "logs"
        before = set(logs.glob(".worker*"))
        self.write("added.cc", "int use(Thing v) { return get(v); }\n")
        # Force a broad rebuild independently of the new C++ addition path.
        self.write("added.ts", "export function linked() { return 1; }\n")
        self.graph("relink")
        profile = "\n".join(p.read_text() for p in set(logs.glob(".worker*")) - before)
        import re
        calls = re.findall(r"headers.cache counts=hits=(\d+).parses=(\d+)", profile)
        self.assertTrue(calls)
        self.assertTrue(all(int(misses) == 0 for _, misses in calls), calls)
        self.graph("clean-add")
        self.assertEqual(self.logical_graph("relink"), self.logical_graph("clean-add"))
        for record in cache.glob("header-syntax-*/*"):
            record.write_bytes(b"truncated")
        self.write("other.cc", "struct Another {};\n")
        self.write("other.ts", "export class Another {}\n")
        self.graph("relink")
        self.graph("clean-other")
        self.assertEqual(self.logical_graph("relink"), self.logical_graph("clean-other"))

    def test_source_addition_is_incremental(self):
        self.write("caller.cc", "int use() { return futureFunction(); }\n")
        self.write("needs_header.cc", '#include "pending.h"\n')
        self.write("py_user.py", "from new_module import new_python_function\nnew_python_function()\n")
        self.graph("newfile")
        for i, (path, source) in enumerate((
            ("new_dir/source.cc", "struct StandaloneRecord {};\n"),
            ("pending.h", "struct PendingRecord {};\n"),
            ("library.cc", "int futureFunction() { return 42; }\n"),
            ("consumer.cc", '#include <public.h>\nint consume() { return futureFunction(); }\n'),
            ("new_module.py", "def new_python_function():\n    return 5\n"),
            ("statuses.rbuf", "namespace app; schema StatusRecord { int32 value; }"),
        )):
            logs = self.root / "newfile/logs"
            before = set(logs.glob(".worker*"))
            self.write(path, source)
            self.graph("newfile")
            profile = "\n".join(p.read_text() for p in set(logs.glob(".worker*")) - before)
            self.assertIn("incremental.done_delta", profile, path)
            if i == 0:
                self.assertIn("delta.preseed_done registry=0 ", profile)
                self.assertIn("closure_plan_done closure=1 ", profile)
            clean = f"newfile-clean{i}"
            self.graph(clean)
            for actual, expected in zip(self.logical_graph("newfile"), self.logical_graph(clean)):
                self.assertEqual((actual - expected, expected - actual), ({}, {}), path)

    def test_warm_watcher_reuses_workspace_and_verifies_counts(self):
        import time

        self.graph("warm")
        cache = self.root / "warm"
        logs = cache / "logs"
        daemon = logs / "cbm-daemon.log"
        start = daemon.stat().st_size
        env = dict(os.environ, CBM_CACHE_DIR=str(cache), CBM_RUNTIME_DIR=str(cache), CBM_PROFILE="1")
        process = subprocess.Popen([BINARY], cwd=self.repo, env=env, stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)

        def send(method, params, num=None):
            request = dict(jsonrpc="2.0", method=method, params=params)
            if num:
                request["id"] = num
            process.stdin.write(json.dumps(request) + "\n")
            process.stdin.flush()
            if num:
                while True:
                    response = json.loads(process.stdout.readline())
                    if response.get("id") == num:
                        self.assertNotIn("error", response)
                        return

        def wait_for(check):
            deadline = time.monotonic() + 25
            while time.monotonic() < deadline:
                if check():
                    return
                time.sleep(.05)
            self.fail(daemon.read_text()[start:][-1600:])

        try:
            send("initialize", dict(protocolVersion="2025-03-26", capabilities={},
                                    clientInfo=dict(name="warm-test", version="1")), 1)
            send("notifications/initialized", {})
            send("tools/call", dict(name="index_repository", arguments=dict(repo_path=str(self.repo))), 2)
            wait_for(lambda: "watcher.baseline" in daemon.read_text()[start:])
            for action, value in (("add", 1), ("edit", 2), ("edit", 3), ("delete", None)):
                previous = set(logs.glob(".worker-log*"))
                if value is None:
                    (self.repo / "sub/warm.cc").unlink()
                else:
                    self.write("sub/warm.cc", f"int UniqueWarmLeaf() {{ return {value}; }}\n")

                def completed():
                    return any("action=_Exit" in f.read_text() for f in set(logs.glob(".worker-log*")) - previous)

                wait_for(completed)
                log = next(f.read_text() for f in set(logs.glob(".worker-log*")) - previous
                           if "action=_Exit" in f.read_text())
                if action == "add":
                    self.assertIn("semantic.resident status=cold", log)
                if action == "delete":
                    self.assertIn("semantic.resident status=hit", log)
                    self.assertIn("semantic.projection mode=merge", log)
                self.assertIn("added=sub/warm.cc", log)
                self.assertIn("delta.transaction result=0", log)
                self.assertIn("incremental.leaf action=" + action, log)
                if action != "add":
                    self.assertIn("manifest.lookup rows=1 path=sub/warm.cc", log)
                    self.assertIn(f"manifest.event path=sub/warm.cc sources={int(value is not None)}", log)
                response = json.loads(next(line for line in log.splitlines() if line.startswith('{"project"')))
                db = cache / (self.project + ".db")
                with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as conn:
                    hashes = conn.execute("SELECT count(*) FROM file_hashes WHERE rel_path='sub/warm.cc'")
                    self.assertEqual(hashes.fetchone()[0], int(value is not None))
                    for table in ("nodes", "edges"):
                        total = conn.execute(f"SELECT count(*) FROM {table} WHERE project=?",
                                             (self.project,)).fetchone()[0]
                        self.assertEqual(response[table], total)
        finally:
            process.stdin.close()
            process.stdout.close()
            process.wait(timeout=15)
        self.graph("warm-clean")
        self.assertEqual(self.logical_graph("warm"), self.logical_graph("warm-clean"))

    def assert_refused_patch(self, cache, db, original):
        with next((cache / "logs").glob(".worker-log*")).open() as worker:
            request = json.loads(worker.readline())
        response = self.root / (cache.name + "-response")
        response.touch(mode=0o600)
        fence = self.root / (cache.name + "-claimed")
        fence.touch(mode=0o600)
        env = dict(os.environ, CBM_CACHE_DIR=str(cache), CBM_RUNTIME_DIR=str(cache), CBM_PROFILE="1")
        result = subprocess.run(
            [BINARY, "cli", "--index-worker", "--index-worker-build", request["build"],
             "index_repository", request["args"], "--response-out", response,
             "--index-worker-publish-fence", fence],
            cwd=self.repo, capture_output=True, text=True, timeout=90, env=env)
        self.assertIn("publication_refused", result.stderr)
        self.assertEqual(db.read_bytes(), original)

    def test_leaf_repairs_skip_registry_until_a_reference_appears(self):
        self.write("nested/leaf.cc", "int leaf() { return 1; }\n")
        self.write("sibling.cc", "int sibling() { return 3; }\n")
        self.graph("leaf")
        logs = self.root / "leaf/logs"
        for step, body in (("edit", "2"), ("delete", None), ("restore", "1"),
                           ("resolve", "sibling()")):
            before = set(logs.glob(".worker*"))
            if body is None:
                (self.repo / "nested/leaf.cc").unlink()
            else:
                self.write("nested/leaf.cc", f"int leaf() {{ return {body}; }}\n")
            self.graph("leaf")
            profile = "\n".join(p.read_text() for p in set(logs.glob(".worker*")) - before)
            if step == "resolve":
                self.assertRegex(profile, r"delta.preseed_done registry=[1-9]")
            else:
                self.assertIn("manifest.lookup rows=1 path=nested/leaf.cc", profile)
                self.assertIn("incremental.leaf action=", profile)
                self.assertNotIn("delta_data_flows", profile)
                # Fresh symbols need their own scores, never the entire graph.
                if step != "delete":
                    self.assertIn("pass.importance_store symbols=1 ", profile)
                    self.assertIn("pass.complexity_store functions=1 ", profile)
                self.assertIn("delta.preseed_done registry=0 ", profile)
                self.assertIn("delta.rehydrate defs=0 ", profile)
            self.graph(step)
            self.assertEqual(self.logical_graph("leaf"), self.logical_graph(step), step)

    def test_edit_and_deletion_commit_in_place_or_roll_back(self):
        self.write("provider.cc", "int provided() { return 1; }\n")
        self.write("client.cc", "int client() { return provided(); }\n")
        self.graph("repair")
        cache = self.root / "repair"
        db = cache / (self.project + ".db")
        inode = db.stat().st_ino
        for step in ("edit", "delete"):
            original = db.read_bytes()
            if step == "edit":
                self.write("provider.cc", "int provided() { return 2; }\n")
            else:
                (self.repo / "provider.cc").unlink()
            self.assert_refused_patch(cache, db, original)
            logs = cache / "logs"
            before = set(logs.glob(".worker*"))
            self.graph("repair")
            profile = "\n".join(p.read_text() for p in set(logs.glob(".worker*")) - before)
            # Stable identities preserve inbound calls through the patch.
            # Removing the callee still requires actual caller resolution.
            if step == "edit":
                self.assertIn("delta.preseed_done registry=0 ", profile)
                self.assertIn("delta.rehydrate defs=0 ", profile)
                self.assertIn("incremental.leaf action=edit", profile)
            else:
                self.assertRegex(profile, r"delta.preseed_done registry=[1-9]")
            self.assertIn("delta.transaction result=0", profile)
            self.assertEqual(db.stat().st_ino, inode)
            self.assertFalse(Path(str(db) + "-journal").exists())
            self.graph(step)
            self.assertEqual(self.logical_graph("repair"), self.logical_graph(step))

    def test_batch_preserves_inbound_calls_and_rolls_back_together(self):
        self.write("one.cc", "int firstProvider() { return 1; }\n")
        self.write("two.cc", "int secondProvider() { return 1; }\n")
        self.write("calls.cc", "".join(
            f"int caller{i}() {{ return firstProvider() + secondProvider(); }}\n"
            for i in range(100)))
        self.graph("batch")
        cache = self.root / "batch"
        db = cache / (self.project + ".db")
        self.write("one.cc", "int firstProvider() { return 22; }\n")
        self.write("two.cc", "int secondProvider() { return 33; }\n")
        self.assert_refused_patch(cache, db, db.read_bytes())
        before = set((cache / "logs").glob(".worker*"))
        self.graph("batch")
        profile = "\n".join(f.read_text() for f in set((cache / "logs").glob(".worker*")) - before)
        self.assertIn("incremental.reparse files=2 headers=0", profile)
        self.assertIn("delta.preseed_done registry=0 ", profile)
        self.assertIn("delta.transaction result=0", profile)
        self.graph("clean-batch")
        self.assertEqual(self.logical_graph("batch"), self.logical_graph("clean-batch"))
        with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as conn:
            self.assertEqual(conn.execute(
                "SELECT count(*) FROM edges e JOIN nodes n ON n.id=e.target_id "
                "WHERE e.type='CALLS' AND n.file_path IN ('one.cc','two.cc')").fetchone()[0], 200)
        self.write("one.cc", "int firstProvider() { return secondProvider(); }\n")
        self.write("two.cc", "int secondProvider() { return 44; }\n")
        self.graph("batch")
        self.graph("batch-relinked")
        self.assertEqual(self.logical_graph("batch"), self.logical_graph("batch-relinked"))

    def test_isolated_addition_transaction_and_fence(self):
        self.graph("atomic")
        cache = self.root / "atomic"
        db = cache / (self.project + ".db")
        original = db.read_bytes()
        inode = db.stat().st_ino
        self.write("leaf.cc", "struct UniqueLeafDeclaration {};\n")
        self.assert_refused_patch(cache, db, original)
        self.graph("atomic")
        self.assertEqual(db.stat().st_ino, inode)
        self.assertFalse(Path(str(db) + "-journal").exists())
        profile = "\n".join(p.read_text() for p in (cache / "logs").glob(".worker*"))
        self.assertIn("delta.transaction result=0", profile)
        self.assertRegex(profile, r"workspace_terms skipped=[1-9]")
        self.graph("atomic-clean")
        self.assertEqual(self.logical_graph("atomic"), self.logical_graph("atomic-clean"))

    def test_workspace_filter_corruption_scans_consumers(self):
        self.write("user.cc", "int use() { return pendingName(); }\n")
        self.graph("workspace")
        index = next((self.root / "workspace").glob("*.workspace-v1"))
        index.write_bytes(b"truncated")
        self.write("resolve.cc", "int pendingName() { return 42; }\n")
        self.graph("workspace")
        self.graph("workspace-clean")
        self.assertEqual(self.logical_graph("workspace"), self.logical_graph("workspace-clean"))

    def test_header_terms_failure_scans_consumers(self):
        self.header.write_text("inline int client() { return missingCall(); }\n")
        self.graph("terms")
        cache = self.root / "terms"
        record = next(p for p in cache.glob("header-terms-*") if not p.suffix)
        record.write_bytes(b"invalid")
        self.write("late.cc", "int missingCall() { return 1; }\n")
        self.graph("terms")
        profile = "\n".join(p.read_text() for p in (cache / "logs").glob(".worker*"))
        self.assertIn("incremental.header_terms scan=required", profile)
        self.assertIn("incremental.done_delta", profile)
        self.graph("terms-clean")
        self.assertEqual(self.logical_graph("terms"), self.logical_graph("terms-clean"))

    def test_source_and_package_changes_match_clean(self):
        self.write("use.cc", "int use() { return later(); }\n")
        self.graph("edits")
        def compare(step, allow_parse=False):
            logs = self.root / "edits/logs"
            before = set(logs.glob(".worker*"))
            self.graph("edits")
            profile = "\n".join(p.read_text() for p in set(logs.glob(".worker*")) - before)
            if not allow_parse:
                self.assertNotRegex(profile, r"headers.cache counts=hits=\d+_parses=[1-9]")
            self.graph(step)
            for actual, expected in zip(self.logical_graph("edits"), self.logical_graph(step)):
                self.assertEqual((actual - expected, expected - actual), ({}, {}), step)

        self.write("added.cc", "int early() { return 1; }\n")
        compare("addition")
        self.write("added.cc", "int later() { return 1; }\n")
        compare("rename-symbol")
        (self.repo / "added.cc").rename(self.repo / "moved.cc")
        compare("rename-file")
        extra = self.package("extras", "3", "more.h")
        compare("add-package", allow_parse=True)
        self.write("moved.cc", '#include <more.h>\nint later() { return 1; }\n')
        compare("include")
        extra.write_text("struct More { int field; };\n")
        compare("header-edit", allow_parse=True)
        (self.links / extra.parents[3].name).unlink()
        compare("remove-package")
        (self.repo / "moved.cc").unlink()
        compare("delete-file")

    def test_deep_header_relink_uses_cached_tree(self):
        self.header.write_text("inline int deep() { return " + "1+" * 2200 + "0; }\n")
        self.graph("deep")
        logs = self.root / "deep/logs"
        before = set(logs.glob(".worker*"))
        self.write("extra.cc", "struct Extra {};\n")
        self.write("extra.ts", "export class Extra {}\n")
        self.graph("deep")
        profile = "\n".join(p.read_text() for p in set(logs.glob(".worker*")) - before)
        self.assertNotIn("headers.cache_limit", profile)
        self.assertRegex(profile, r"headers.cache counts=hits=[1-9]\d*_parses=0_")
        self.graph("deep-clean")
        self.assertEqual(self.logical_graph("deep"), self.logical_graph("deep-clean"))

    def test_visibility_macro_preserves_class_location(self):
        self.header.write_text("// declaration\nclass Q_WIDGETS_EXPORT QPanel : public QObject {\n"
                               "public:\n    int width() const;\n};\n")
        nodes, _ = self.graph("visibility")
        self.assertTrue(any(kind == "Class" and name == "QPanel" for kind, name, _, _ in nodes))
        with sqlite3.connect(self.root / "visibility" / (self.project + ".db")) as c:
            self.assertEqual(c.execute("SELECT start_line,end_line FROM nodes "
                                       "WHERE label='Class' AND name='QPanel'").fetchall(), [(2, 5)])

    def test_manifest_cache_revalidates_content(self):
        expected = self.graph("inventory")
        cache = self.root / "inventory"
        logs = cache / "logs"
        before = set(logs.glob(".worker*"))
        self.assertEqual(expected, self.graph("inventory"))
        profile = "\n".join(p.read_text() for p in set(logs.glob(".worker*")) - before)
        self.assertRegex(profile, r"decoded=0.reused=[1-9]")
        for entry in cache.glob("header-list-v1-*"):
            entry.write_bytes(b"corrupt")
        self.assertEqual(expected, self.graph("inventory"))
        manifest = self.header.parents[2] / "release-files.json"
        stamp = manifest.stat()
        manifest.write_text(manifest.read_text().replace("public.h", "second.h"))
        self.header.rename(self.header.with_name("second.h"))
        os.utime(manifest, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        actual, _ = self.graph("inventory")
        self.assertTrue(any(path.endswith("/second.h") for _, _, path, _ in actual))
        self.assertFalse(any(path.endswith("/public.h") for _, _, path, _ in actual))

    def test_inventory_exceeds_descriptor_limit(self):
        manifest = self.header.parents[2] / "release-files.json"
        files = []
        for i in range(1200):
            name = f"copy{i}.h"
            (self.header.parent / name).write_text("struct Shared {};\n")
            files.append({"kind": "file", "path": "include/" + name})
        manifest.write_text(json.dumps({"files": files}))
        import resource
        limits = resource.getrlimit(resource.RLIMIT_NOFILE)
        # The child cannot raise its hard limit. Leave the runner unchanged.
        self.limit_fds = True
        nodes, _ = self.graph("limited")
        self.assertEqual(resource.getrlimit(resource.RLIMIT_NOFILE), limits)
        profile = "\n".join(p.read_text() for p in (self.root / "limited/logs").glob(".worker*"))
        self.assertIn("headers.syntax reused=1199", profile)
        self.assertEqual(len({row[2] for row in nodes if row[1] == "Shared"}), len(files))

    def test_recursive_globs_have_independent_exclusions(self):
        self.write("configs/production/controller.yaml", "name: controller")
        self.write("configs/other.yaml", "name: other")
        self.write("configs/sub/BUILD", "")
        self.write("configs/sub/missing.yaml", "nested: yes")
        self.write("configs/x/y/test/z/item.yaml", "name: item")
        self.write("BUILD.bazel", """
py_library(name="policy_sources", data=glob(["configs/**"], exclude=["configs/other.yaml"]))
py_library(name="reverse", data=glob(exclude=["configs/other.yaml"], include=["configs/**"]))
py_library(name="invalid", data=glob(["configs/**"], allow_empty=flag))
py_library(name="malformed", data=glob(["configs/**", "foo**"]))
py_library(name="mixed", data=glob(["configs/**"], exclude=["configs/**/*.yaml"])
                           + glob(["configs/**/test/**/*.yaml"]) + ["configs/other.yaml"])
""")
        _, edges = self.graph("globs")
        def files(label):
            return {dest for src, kind, dest in edges if src == label and kind == "BAZEL_DATA"}
        self.assertEqual(files("//:policy_sources"), {"controller.yaml", "item.yaml"})
        self.assertEqual(files("//:reverse"), files("//:policy_sources"))
        self.assertFalse(files("//:invalid") | files("//:malformed"))
        self.assertEqual(files("//:mixed"), {"other.yaml", "item.yaml"})

    def test_malformed_manifest_preserves_prior_generation(self):
        self.graph("bad-list")
        expected = self.logical_graph("bad-list")
        manifest = self.header.parents[2] / "release-files.json"
        original = manifest.read_bytes()
        manifest.write_bytes(b'{"files":[')
        result = self.command("bad-list", "index_repository", "--repo-path", str(self.repo))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.logical_graph("bad-list"), expected)
        manifest.write_bytes(original)
        self.graph("bad-list")
        self.assertEqual(self.logical_graph("bad-list"), expected)

    def test_unavailable_root_preserves_graph_and_withholds_source(self):
        nodes, edges = self.graph("cache")
        qn = next(q for _, name, _, q in nodes if name == "zlibType")
        moved = self.root / "offline"
        self.external.rename(moved)
        refresh = self.command("cache", "index_repository", "--repo-path", str(self.repo))
        self.assertNotEqual(refresh.returncode, 0)
        snippet = self.command("cache", "get_code_snippet", "--project", self.project,
                               "--qualified-name", qn)
        self.assertIn("content_verified: false", snippet.stdout)
        self.assertNotIn("struct zlibType", snippet.stdout)
        search = self.command("cache", "search_graph", "--project", self.project,
                              "--name-pattern", "Event")
        self.assertIn("RbufSchema", search.stdout)
        moved.rename(self.external)
        self.assertEqual((nodes, edges), self.graph("cache"))

    def test_select_alias_and_reverse_type_impact(self):
        self.write("BUILD.bazel", """
cc_library(name="selected", deps=select({"//cfg:host": [":events"]}))
alias(name="other", actual=":selected")
rb(name="events", srcs=["events.rbuf"], deps=[":common"])
rb(name="common", srcs=["common.rbuf"])
""")
        self.write("common.rbuf", 'namespace app; include "events.rbuf"; schema Id { int32 value; }')
        _, edges = self.graph("impact")
        self.assertIn(("//:selected", "BAZEL_DEPENDS_ON", "//:events"), edges)
        self.assertIn(("//:other", "BAZEL_ALIAS", "//:selected"), edges)
        query = ("MATCH (b:BazelTarget)-[:BAZEL_SOURCE]->(f:File)-[:DEFINES]->(s:RbufSchema)"
                 "-[:RBUF_MEMBER]->(m:RbufField)-[:RBUF_TYPE]->(t:RbufSchema) "
                 "WHERE t.name = 'Id' RETURN b.name, s.name, m.name LIMIT 3")
        impact = self.command("impact", "query_graph", "--project", self.project, "--query", query)
        self.assertIn("//:events", impact.stdout)
        self.assertIn("Event", impact.stdout)
        self.write("BUILD.bazel", 'rb(name="common", srcs=["common.rbuf"])')
        after = self.graph("impact")
        self.assertFalse(any(name == "//:events" for _, name, _, _ in after[0]))
        self.assertEqual(after, self.graph("clean"))

    def test_rule_change_and_package_rotation(self):
        nodes, edges = self.graph("refresh")
        self.assertIn(("//:events", "BAZEL_SOURCE", "events.rbuf"), edges)
        self.write(".gitignore", "events.rbuf\n")
        filtered, links = self.graph("refresh")
        self.assertFalse(any(path == "events.rbuf" for _, _, path, _ in filtered))
        self.assertNotIn(("//:events", "BAZEL_SOURCE", "events.rbuf"), links)
        self.write(".gitignore", "output/\n*.gen.cc\n!keep.gen.cc\n")
        self.assertEqual((nodes, edges), self.graph("refresh"))
        (self.links / self.header.parents[3].name).unlink()
        self.package("zlib", "1", "public.h")
        self.package("gcc", "2", "compiler.h")
        logs = self.root / "refresh" / "logs"
        before = set(logs.glob(".worker*"))
        rotated, links = self.graph("refresh")
        profile = "\n".join(p.read_text() for p in set(logs.glob(".worker*")) - before)
        self.assertIn("incremental.done_delta", profile)
        self.assertEqual(profile.count("msg=headers.reparse "), 1)
        self.assertNotIn("libccd_double", profile)
        self.assertIn(("main.cc", "IMPORTS", "public.h"), links)
        files = [p for kind, _, p, _ in rotated if kind == "File" and p.startswith("@bazel-headers/")]
        self.assertIn("@bazel-headers/test/zlib/" + "1" * 64 + "/public.h", files)
        self.assertFalse(any("a" * 64 in p or "/gcc/" in p for p in files))
        self.assertEqual((rotated, links), self.graph("rebuild"))

    def test_discovery_links_and_refresh(self):
        nodes, edges = self.graph("incremental")
        files = {path for kind, _, path, _ in nodes if kind == "File"}
        paths = [str(p.relative_to(self.repo)) for p in self.repo.rglob("*")
                 if p.is_file() and "@bazel-headers" not in p.parts and p.suffix in (".cc", ".py", ".rbuf")]
        ignored = subprocess.run(["git", "check-ignore", "--no-index", "-z", "--stdin"],
                                 input="\0".join(paths)+"\0", cwd=self.repo, text=True,
                                 capture_output=True, check=True).stdout.split("\0")
        self.assertEqual(files.intersection(paths), set(paths).difference(ignored))
        external = {Path(p).name for p in files if p.startswith("@bazel-headers/")}
        self.assertEqual(external, {"public.h", "ccd.h"})
        self.assertFalse(any(n == "fake" for _, n, _, _ in nodes))
        self.assertIn(("//:events", "BAZEL_DEPENDS_ON", "//:common"), edges)
        self.assertIn(("//:events", "BAZEL_SOURCE", "events.rbuf"), edges)
        self.assertIn(("id", "RBUF_TYPE", "Id"), edges)
        self.assertIn(("//:native", "BAZEL_SOURCE", "main.cc"), edges)
        self.assertNotIn(("//:native", "BAZEL_SOURCE", "skip.cc"), edges)
        self.assertNotIn(("//:native", "BAZEL_SOURCE", "test.cc"), edges)
        qn = next(q for _, name, _, q in nodes if name == "zlibType")
        result = self.command("incremental", "get_code_snippet", "--project", self.project,
                              "--qualified-name", qn)
        self.assertIn("struct zlibType", result.stdout)
        denied = self.command("restricted", "index_repository", "--repo-path",
                              str(self.repo), allowed=self.repo)
        self.assertNotEqual(denied.returncode, 0)
        self.header.write_text("struct RenamedType { int id; };\n")
        changed, links = self.graph("incremental")
        self.assertEqual(links, edges)
        self.assertTrue(any(n == "RenamedType" for _, n, _, _ in changed))
        self.assertFalse(any(n == "zlibType" for _, n, _, _ in changed))
        self.assertEqual((changed, links), self.graph("clean"))
        for link in self.links.iterdir():
            link.unlink()
        self.assertFalse(any(p.startswith("@bazel-headers/") for _, _, p, _ in self.graph("incremental")[0]))


if __name__ == "__main__":
    unittest.main()
