import hashlib
import io
import json
import os
import sqlite3
import sys
import zipfile

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "collectors"))

import app_vulns  # noqa: E402
import javadb  # noqa: E402


def make_jar(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()


def sha(b):
    return hashlib.sha1(b).hexdigest()


MANIFEST = b"Manifest-Version: 1.0\nImplementation-Title: widget\nImplementation-Version: 1.0\nImplementation-Vendor-Id: com.acme\n"
INNER = make_jar({"META-INF/MANIFEST.MF": MANIFEST, "x.class": b"1"})
OUTER = make_jar({"BOOT-INF/lib/inner-lib-2.3.4.jar": INNER, "META-INF/MANIFEST.MF": b"Implementation-Title: app\n"})


class Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class Titan:
    """Stands in for titan's POST /javadb/lookup: knows some rows, records what it was asked."""

    def __init__(self, rows=(), fail=False):
        self.rows, self.fail, self.asked = list(rows), fail, []

    def __call__(self, req, timeout=None):
        assert req.headers["Authorization"] == "Bearer tok"
        assert req.full_url.endswith("/javadb/lookup") and req.get_method() == "POST"
        if self.fail:
            raise OSError("titan unreachable")
        q = json.loads(req.data)
        self.asked.append(q)
        out = []
        for r in self.rows:
            if r[3] in q["sha1"] or [r[0], r[1]] in q["ga"] or [r[1], r[2]] in q["av"]:
                out.append(r)
        return Resp(json.dumps({"updated_at": "2026-12-20T00:00:00Z", "rows": out}).encode())


@pytest.fixture
def cfg(tmp_path):
    (tmp_path / "token").write_text("tok\n")
    return {"server": "https://titan.example/trivy", "token_file": str(tmp_path / "token"), "cache_dir": str(tmp_path / "cache")}


@pytest.fixture
def app(tmp_path):
    d = tmp_path / "app"
    (d / "lib").mkdir(parents=True)
    (d / "lib" / "app.jar").write_bytes(OUTER)
    return d


def rows_of(cfg):
    con = sqlite3.connect(os.path.join(javadb.db_dir(cfg["cache_dir"]), "trivy-java.db"))
    try:
        return con.execute("SELECT a.group_id, a.artifact_id, i.version, i.sha1, i.archive_type FROM indices i "
                           "JOIN artifacts a ON a.id = i.artifact_id").fetchall()
    finally:
        con.close()


def test_facts_include_nested_jar(tmp_path):
    p = tmp_path / "app.jar"
    p.write_bytes(OUTER)
    f = javadb.file_facts(str(p), javadb.Budget())
    assert f["sha1"] == [sha(OUTER), sha(INNER)] or set(f["sha1"]) == {sha(OUTER), sha(INNER)}
    assert ["com.acme", "widget"] in f["ga"]
    assert ["inner-lib", "2.3.4"] in f["av"]


def test_manifest_like_trivy():
    assert javadb.parse_manifest(MANIFEST) == ["com.acme", "widget"]
    assert javadb.parse_manifest(b"Bundle-SymbolicName: org.x.core\nBundle-Name: core\nBundle-Version: 1\n") == ["org.x", "core"]
    assert javadb.parse_manifest(b"Implementation-Title: x\nImplementation-Version: %ver\nImplementation-Vendor: v\n") is None
    assert javadb.parse_manifest(b"Implementation-Title: x\n") is None


def test_unreadable_zip_still_has_its_checksum(tmp_path):
    p = tmp_path / "broken.jar"
    p.write_bytes(b"not a zip")
    assert javadb.file_facts(str(p), javadb.Budget())["sha1"] == [sha(b"not a zip")]


def test_prepare_builds_mini_db_readable_by_sqlite(cfg, app):
    row = ["org.acme", "inner-lib", "2.3.4", sha(INNER), "jar"]
    t = Titan([row])
    msg = javadb.prepare(cfg, str(app), now=1_000_000, opener=t)
    assert "1 jars" in msg
    assert javadb.present(cfg["cache_dir"])
    assert rows_of(cfg) == [("org.acme", "inner-lib", "2.3.4", bytes.fromhex(sha(INNER)), "jar")]
    meta = json.load(open(os.path.join(javadb.db_dir(cfg["cache_dir"]), "metadata.json")))
    assert meta["Version"] == 1 and meta["UpdatedAt"] == "2026-12-20T00:00:00Z" and meta["NextUpdate"] > "2100"
    assert os.path.getsize(os.path.join(javadb.db_dir(cfg["cache_dir"]), "trivy-java.db")) < 100_000
    assert len(t.asked) == 1 and sha(OUTER) in t.asked[0]["sha1"]


def test_answers_are_cached_and_unchanged_jars_not_asked_again(cfg, app):
    t = Titan([["org.acme", "inner-lib", "2.3.4", sha(INNER), "jar"]])
    javadb.prepare(cfg, str(app), now=1_000_000, opener=t)
    javadb.prepare(cfg, str(app), now=1_000_100, opener=t)  # even "unknown" answers are kept
    assert len(t.asked) == 1
    # a new jar: only its keys are asked
    new = make_jar({"a": b"new"})
    (app / "lib" / "new-1.0.jar").write_bytes(new)
    javadb.prepare(cfg, str(app), now=1_000_200, opener=t)
    assert len(t.asked) == 2 and t.asked[1]["sha1"] == [sha(new)] and t.asked[1]["av"] == [["new", "1.0"]]
    # a week later everything is asked again
    javadb.prepare(cfg, str(app), now=1_000_000 + 8 * 86400, opener=t)
    assert len(t.asked) == 3 and sha(OUTER) in t.asked[2]["sha1"]


def test_titan_down_uses_cache_but_unknown_jar_is_an_error(cfg, app):
    javadb.prepare(cfg, str(app), now=1_000_000, opener=Titan([["org.acme", "inner-lib", "2.3.4", sha(INNER), "jar"]]))
    down = Titan(fail=True)
    assert "unreachable" in javadb.prepare(cfg, str(app), now=1_000_000 + 9 * 86400, opener=down)  # stale: asks, fails, keeps
    assert len(rows_of(cfg)) == 1
    (app / "lib" / "other.jar").write_bytes(make_jar({"b": b"2"}))
    with pytest.raises(javadb.JavaDBError, match="did not answer"):
        javadb.prepare(cfg, str(app), now=1_000_000 + 9 * 86400, opener=down)
    assert len(rows_of(cfg)) == 1  # the earlier database stays


def test_titan_down_first_time(cfg, app):
    with pytest.raises(javadb.JavaDBError):
        javadb.prepare(cfg, str(app), now=1, opener=Titan(fail=True))
    assert not javadb.present(cfg["cache_dir"])


def test_budget_leaves_the_rest_for_the_next_run(cfg, app, monkeypatch):
    for i in range(5):
        (app / "lib" / ("j%d.jar" % i)).write_bytes(make_jar({"f": str(i).encode()}))
    monkeypatch.setattr(javadb, "MAX_JARS", 2)
    t = Titan()
    assert "partial" in javadb.prepare(cfg, str(app), now=1, opener=t)
    seen = sum(len(q["sha1"]) for q in t.asked)
    assert 0 < seen < 6
    for _ in range(4):
        javadb.prepare(cfg, str(app), now=2, opener=t)
    assert sum(len(q["sha1"]) for q in t.asked) >= 7  # 6 jars, the first with its nested one


def test_migration_removes_big_db_and_fetch_leftovers(cfg):
    cache = cfg["cache_dir"]
    os.makedirs(os.path.join(cache, "java-db-fetch"))
    open(os.path.join(cache, "java-db-fetch", "java-db.tar.gz.part"), "wb").write(b"x")
    os.makedirs(javadb.db_dir(cache))
    open(os.path.join(javadb.db_dir(cache), "metadata.json"), "w").write("{}")
    with open(os.path.join(javadb.db_dir(cache), "trivy-java.db"), "wb") as f:
        f.truncate(javadb.BIG_DB_BYTES + 1)  # sparse
    open(os.path.join(cache, "java-db.checked"), "w").write("1")
    assert javadb.migrate(cache)
    assert not os.path.exists(os.path.join(cache, "java-db-fetch"))
    assert not os.path.exists(javadb.db_dir(cache))
    assert not os.path.exists(os.path.join(cache, "java-db.checked"))
    assert not javadb.migrate(cache)


def test_migration_keeps_a_mini_db(cfg, app):
    javadb.prepare(cfg, str(app), now=1, opener=Titan())
    assert not javadb.migrate(cfg["cache_dir"])
    assert javadb.present(cfg["cache_dir"])


def test_has_jars(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "package.json").write_text("{}")
    assert not javadb.has_jars(str(tmp_path))
    (tmp_path / "a" / "lib").mkdir()
    (tmp_path / "a" / "lib" / "x.JAR").write_text("")
    assert javadb.has_jars(str(tmp_path))
    assert javadb.has_jars("nginx:1.25")  # an image: cannot tell
    for i in range(20):
        (tmp_path / "b").mkdir(exist_ok=True)
        (tmp_path / "b" / str(i)).write_text("")
    assert javadb.has_jars(str(tmp_path / "b"), budget_entries=5)  # too big to look at: assume


def test_trivy_never_downloads_the_java_db():
    cmd = app_vulns.command({"server": "https://t/trivy"}, "dir", "/srv/app")
    assert "--skip-java-db-update" in cmd
    assert "--skip-java-db-update" in app_vulns.command({"server": "https://t/trivy"}, "image", "nginx")


def test_scan_without_jar_asks_nobody_and_leaves_a_stub(cfg, tmp_path):
    target = tmp_path / "plain"
    target.mkdir()
    runs = []
    out = app_vulns.scan(cfg, "dir", str(target), run=lambda c, k, t: runs.append(t) or {"counts": {}}, fetch=lambda *a: pytest.fail("asked titan"))
    assert out == {"counts": {}} and runs == [str(target)]
    assert not javadb.present(cfg["cache_dir"])  # a stub only
    assert os.path.exists(os.path.join(javadb.db_dir(cfg["cache_dir"]), "metadata.json"))


def test_scan_with_jar_prepares_before_trivy_runs(cfg, app):
    order = []
    app_vulns.scan(cfg, "container", str(app), run=lambda c, k, t: order.append("run") or {}, fetch=lambda c, t: order.append("prepare"))
    assert order == ["prepare", "run"]


def test_scan_dir_with_jar_does_not_ask_titan(cfg, app):
    # `trivy fs` (dir targets) does not read jars: no hashing, a stub is enough
    app_vulns.scan(cfg, "dir", str(app), run=lambda c, k, t: {}, fetch=lambda *a: pytest.fail("asked titan"))
    assert os.path.exists(os.path.join(javadb.db_dir(cfg["cache_dir"]), "metadata.json"))


def test_scan_with_jar_and_titan_down_is_reported_not_checked(cfg, app):
    def fetch(c, t):
        raise javadb.JavaDBError("titan unreachable")

    with pytest.raises(RuntimeError, match="not checked"):
        app_vulns.scan(cfg, "binary", str(app), run=lambda c, k, t: pytest.fail("ran"), fetch=fetch)


def test_images_are_not_walked(cfg):
    app_vulns.scan(cfg, "image", "nginx:1.25", run=lambda c, k, t: {}, fetch=lambda *a: pytest.fail("asked titan"))


def test_other_errors_are_passed_on(cfg, tmp_path):
    def run(c, kind, t):
        raise RuntimeError("context deadline exceeded")

    with pytest.raises(RuntimeError, match="deadline"):
        app_vulns.scan(cfg, "dir", str(tmp_path), run=run)


def test_big_nested_jar_goes_through_a_temp_file(tmp_path, monkeypatch):
    monkeypatch.setattr(javadb, "SPOOL", 10)
    p = tmp_path / "app.jar"
    p.write_bytes(OUTER)
    f = javadb.file_facts(str(p), javadb.Budget())
    assert ["com.acme", "widget"] in f["ga"]
