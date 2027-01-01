"""수집 → 후보 → 라벨 → 교차 확인 시험. 네트워크와 Semgrep 없이 돈다(가짜 gh·가짜 다운로드)."""

import json
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import HTTPServer
from pathlib import Path
from unittest import mock

from labeling import collect as C
from labeling.agreement import agree, finalize, kappa
from labeling.extract import assign_splits, extract, related_repos, rule_hint, scanner_findings, split_of
from labeling.review import differs_from_rule, new_batch, review_path
from labeling.server import PAGE, make_handler
from labeling.store import SAFE_REASONS, Store, queue_order

JAVA_RSA = b'''import java.security.*;
class A {
    KeyPair make() throws Exception {
        return KeyPairGenerator.getInstance("RSA").generateKeyPair();
    }
    byte[] digest(byte[] d) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(d);
    }
}
'''


def fake_gh(responses):
    calls = []

    def run(args):
        calls.append(args)
        if "graphql" in args:
            return json.dumps(responses["graphql"](args))
        if "search/code" in args:
            page = int(next(a for a in args if a.startswith("page=")).split("=")[1])
            return json.dumps(responses["search"](page))
        return json.dumps(responses[args[1]])
    run.calls = calls
    return run


class CollectTest(unittest.TestCase):
    def test_검색은_쪽마다_쉬고_100개_미만이면_멈춘다(self):
        pages = {1: [{"repository": {"full_name": f"o/r{i}"}, "path": "A.java", "sha": "s"} for i in range(100)],
                 2: [{"repository": {"full_name": "o/z"}, "path": "B.java", "sha": "s"}]}
        run = fake_gh({"search": lambda p: {"total_count": 101, "items": pages.get(p, [])}})
        slept = []
        hits = C.search_code("RSA", 10, run, slept.append, log=lambda *_: None)
        self.assertEqual(101, len(hits))
        self.assertEqual([6.5], slept)
        self.assertIn("q=RSA language:java", run.calls[0])

    def test_허용_라이선스_포크_아님_시험·vendor_폴더_아님만_고르고_저장소당_상한(self):
        info = {"ok/a": {"fork": False, "license": "MIT", "commit": "c1"},
                "gpl/b": {"fork": False, "license": "GPL-3.0", "commit": "c2"},
                "fork/c": {"fork": True, "license": "MIT", "commit": "c3"},
                "none/d": {"fork": False, "license": "", "commit": "c4"}}
        hits = [C.Hit("ok/a", p, "s", "q") for p in
                ["src/A.java", "src/test/T.java", "vendor/V.java", "build/B.java", "src/A.java", "src/B.java",
                 "src/C.java", "README.md"]]
        hits += [C.Hit(r, "A.java", "s", "q") for r in ("gpl/b", "fork/c", "none/d", "gone/e")]
        repos, chosen = C.select(hits, info, max_files_per_repo=2)
        self.assertEqual([("ok/a", "c1", "MIT")], [(r.repo, r.commit, r.license) for r in repos])
        self.assertEqual(["src/A.java", "src/B.java"], [h.path for h in chosen])

    def test_GraphQL은_묶어서_묻고_없는_저장소는_빈_정보(self):
        def graphql(args):
            q = next(a for a in args if a.startswith("query="))
            self.assertIn('repository(owner: "o", name: "a")', q)
            return {"data": {"r0": {"isFork": False, "licenseInfo": {"spdxId": "MIT"},
                                    "defaultBranchRef": {"target": {"oid": "abc"}}}, "r1": None}}
        info = C.repo_info(["o/a", "o/gone"], fake_gh({"graphql": graphql}), log=lambda *_: None)
        self.assertEqual({"o/a": {"fork": False, "license": "MIT", "commit": "abc"},
                          "o/gone": {"fork": False, "license": "", "commit": ""}}, info)

    def test_GraphQL_일시_오류는_다시_하고_끝내_실패한_묶음은_넣지_않는다(self):
        answers = iter(["<html>502</html>", json.dumps({"data": {"r0": None}}),   # 1묶음: 한 번 실패 후 성공
                        "", "", "", ""])                                          # 2묶음: 계속 실패
        saved, slept, logs = [], [], []
        info = C.repo_info(["o/a", "o/b"], lambda args: next(answers), batch=1, on_batch=saved.append,
                           sleep=slept.append, log=logs.append)
        self.assertEqual(["o/a"], list(info))
        self.assertEqual([{"o/a": {"fork": False, "license": "", "commit": ""}}], saved)
        self.assertEqual([5, 1.0, 5, 10, 15, 20], slept)  # 실패하면 5·10·15·20초, 성공한 묶음 뒤에 1초
        self.assertIn("<html>502</html>", logs[0])

    def test_gh_오류_문구가_로그에_남는다(self):
        def run(args):
            raise RuntimeError("gh api graphql 실패: HTTP 403: You have exceeded a secondary rate limit")
        logs = []
        C.repo_info(["o/a"], run, sleep=lambda s: None, log=logs.append, retries=1)
        self.assertIn("secondary rate limit", logs[0])

    def test_고정한_커밋으로_받고_blob_해시를_비교한다(self):
        with tempfile.TemporaryDirectory() as d:
            raw = Path(d)
            urls = []
            rows = C.download([C.Repo("o/a", "c1", "MIT")],
                              [C.Hit("o/a", "src/A.java", C.blob_sha(JAVA_RSA), "q"),
                               C.Hit("o/a", "../../etc/x.java", "s", "q")],
                              raw, fetch=lambda u: urls.append(u) or JAVA_RSA, log=lambda *_: None)
            self.assertEqual(["https://raw.githubusercontent.com/o/a/c1/src/A.java"], urls)
            self.assertEqual("true", rows[0]["same_as_indexed"])
            self.assertEqual(JAVA_RSA, (raw / "o__a" / "src" / "A.java").read_bytes())
            self.assertEqual(1, len(rows))  # ..이 섞인 경로는 받지 않음

    def test_올린_CSV대로_다시_받고_CSV는_바꾸지_않는다(self):
        with tempfile.TemporaryDirectory() as d:
            ds, raw = Path(d) / "datasets", Path(d) / "raw"
            C.write_csv(ds / "sources.csv", [{"repo": "o/a", "commit": "c1", "license": "MIT", "split": ""}],
                        ["repo", "commit", "license", "split"])
            files = [{"repo": "o/a", "path": "src/A.java", "query": "q", "blob_sha": C.blob_sha(JAVA_RSA),
                      "same_as_indexed": "true"},
                     {"repo": "o/a", "path": "src/B.java", "query": "q", "blob_sha": "다른해시", "same_as_indexed": ""},
                     {"repo": "x/gone", "path": "Z.java", "query": "q", "blob_sha": "s", "same_as_indexed": ""}]
            C.write_csv(ds / "files.csv", files, ["repo", "path", "query", "blob_sha", "same_as_indexed"])
            before = {p.name: p.read_bytes() for p in ds.iterdir()}
            urls = []
            result = C.fetch_recorded(ds, raw, fetch=lambda u: urls.append(u) or JAVA_RSA, log=lambda *_: None)
            self.assertEqual(sorted(urls), ["https://raw.githubusercontent.com/o/a/c1/src/A.java",
                                            "https://raw.githubusercontent.com/o/a/c1/src/B.java"])
            self.assertEqual({"files": 2, "fetched": 2, "missing": 0, "mismatch": 1}, result)  # sources에 없는 저장소는 뺌
            self.assertEqual(before, {p.name: p.read_bytes() for p in ds.iterdir()})
            with self.assertRaises(RuntimeError):
                C.fetch_recorded(Path(d) / "없음", raw, fetch=lambda u: JAVA_RSA, log=lambda *_: None)

    def test_공백이_든_경로는_인코딩하고_한_파일이_실패해도_나머지는_받는다(self):
        with tempfile.TemporaryDirectory() as d:
            raw = Path(d)
            urls = []

            def fetch(u):
                urls.append(u)
                if "Bad" in u:
                    raise ValueError("URL can't contain control characters")
                return JAVA_RSA
            rows = C.download([C.Repo("o/a", "c1", "MIT")],
                              [C.Hit("o/a", "JDK 10/src/A#1.java", "s", "q"), C.Hit("o/a", "Bad.java", "s", "q"),
                               C.Hit("o/a", "src/C.java", "s", "q")], raw, fetch=fetch, log=lambda *_: None)
            self.assertIn("https://raw.githubusercontent.com/o/a/c1/JDK%2010/src/A%231.java", urls)
            self.assertEqual(["JDK 10/src/A#1.java", "src/C.java"], [r["path"] for r in rows])  # 입력 순서 유지
            self.assertTrue((raw / "o__a" / "JDK 10" / "src" / "A#1.java").exists())

    def test_다시_돌리면_저장해_둔_검색_결과와_저장소_정보를_쓴다(self):
        with tempfile.TemporaryDirectory() as d:
            datasets, raw = Path(d) / "datasets", Path(d) / "raw"
            search_calls = []

            def search(page):
                search_calls.append(page)
                return {"total_count": 1, "items": [{"repository": {"full_name": "o/a"}, "path": "A.java", "sha": "s"}]}

            def graphql(args):
                return {"data": {"r0": {"isFork": False, "licenseInfo": {"spdxId": "MIT"},
                                        "defaultBranchRef": {"target": {"oid": "c1"}}}}}
            run = fake_gh({"search": search, "graphql": graphql})
            with mock.patch.object(C, "FIXED_SOURCES", []):
                for _ in range(2):
                    C.collect(datasets, raw, ["RSA"], 1, 10, run, fetch=lambda u: JAVA_RSA, sleep=lambda s: None,
                              log=lambda *_: None)
            self.assertEqual([1], search_calls)  # 두 번째는 검색하지 않음
            self.assertEqual(1, sum("graphql" in c for c in run.calls))
            self.assertIn("o/a,c1,MIT", (datasets / "sources.csv").read_text())
            self.assertIn("o/a,A.java,RSA", (datasets / "files.csv").read_text())

    def test_blob_해시는_git과_같다(self):
        self.assertEqual("e69de29bb2d1d6434b8b29ae775ad8c2e48c5391", C.blob_sha(b""))  # git hash-object /dev/null

    def test_Semgrep이_건너뛰는_폴더(self):
        self.assertTrue(C.scanner_skips("a/vendor/b/X.java"))
        self.assertTrue(C.scanner_skips("tests/X.java"))
        self.assertFalse(C.scanner_skips("src/main/java/testing/X.java"))
        self.assertFalse(C.scanner_skips("test.java"))


def make_dataset(d: Path, repos: dict[str, bytes], splits: dict[str, str] | None = None,
                 paths: dict[str, str] | None = None) -> tuple[Path, Path]:
    datasets, raw = d / "datasets", d / "raw"
    sources, files = [], []
    for repo, data in repos.items():
        path = (paths or {}).get(repo, "src/A.java")
        sources.append({"repo": repo, "commit": "c" + repo[-1], "license": "MIT", "split": (splits or {}).get(repo, "")})
        files.append({"repo": repo, "path": path, "query": "q", "blob_sha": "", "same_as_indexed": ""})
        p = C.raw_path(raw, repo, path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    C.write_csv(datasets / "sources.csv", sources, ["repo", "commit", "license", "split"])
    C.write_csv(datasets / "files.csv", files, ["repo", "path", "query", "blob_sha", "same_as_indexed"])
    return datasets, raw


class ExtractTest(unittest.TestCase):
    def test_후보와_분할과_중복_제거(self):
        with tempfile.TemporaryDirectory() as d:
            # o/a와 o/b는 같은 코드(포크·복사본). o/t는 고정 시험 세트라 같은 파일을 가진 o/a, o/b도 시험 세트로 간다
            datasets, raw = make_dataset(Path(d), {"o/a": JAVA_RSA, "o/b": JAVA_RSA.replace(b"    ", b"\t"),
                                                   "o/t": JAVA_RSA}, {"o/t": "test"})
            rows = extract(datasets, raw, rule_findings={}, log=lambda *_: None)
            self.assertEqual(2, len(rows))  # KeyPairGenerator, MessageDigest 한 번씩만
            self.assertTrue(all(r["split"] == "test" and r["blind"] == "true" for r in rows))
            self.assertEqual({"2"}, {str(r["duplicates"]) for r in rows})
            csv_text = (datasets / "candidates.csv").read_text(encoding="utf-8")
            self.assertNotIn("getInstance", csv_text)  # 코드는 저장소에 올리는 파일에 넣지 않는다
            snippets = (raw / "_work" / "snippets.jsonl").read_text(encoding="utf-8")
            self.assertIn("KeyPairGenerator.getInstance", snippets)
            self.assertEqual({}, json.loads((raw / "_work" / "rules.json").read_text()))  # 시험 세트는 규칙 결과 없음

    def test_이름만_바꾼_시험_세트_사본은_학습에서_뺀다(self):
        with tempfile.TemporaryDirectory() as d:
            renamed = (JAVA_RSA.replace(b"make", b"createKeys").replace(b"class A", b"class Other")
                       .replace(b"digest(byte[] d)", b"hash(byte[] input)").replace(b"digest(d)", b"digest(input)"))
            other = JAVA_RSA.replace(b'"RSA"', b'"EC"')  # 알고리즘이 다르면 다른 코드
            datasets, raw = make_dataset(Path(d), {"o/t": JAVA_RSA, "o/a": renamed, "o/b": other},
                                         {"o/t": "test", "o/a": "train", "o/b": "train"})
            rows = extract(datasets, raw, rule_findings={}, log=lambda *_: None)
            self.assertEqual({("o/t", "KeyPairGenerator"), ("o/t", "MessageDigest"), ("o/b", "KeyPairGenerator")},
                             {(r["repo"], r["api"]) for r in rows})

    def test_JDK·Android·Bouncy_Castle_소스_사본은_뺀다(self):
        def java(package: str, alg: str, digest: str) -> bytes:
            # 파일마다 코드를 다르게 한다. 같으면 패키지로 거르지 않아도 중복 제거에서 빠져 시험이 아무것도 확인하지 못한다
            return (f"package {package};\n".encode()
                    + JAVA_RSA.replace(b'"RSA"', f'"{alg}"'.encode()).replace(b'"SHA-256"', f'"{digest}"'.encode()))

        with tempfile.TemporaryDirectory() as d:
            datasets, raw = make_dataset(Path(d), {
                "o/a": java("sun.security.x509", "RSA", "SHA-256"),
                "o/b": java("com.example.javaapp", "EC", "SHA-384"),
                "o/c": java("org.bouncycastle.x", "DSA", "SHA-512"),
                "o/d": java("org.jcp.xml.dsig.internal.dom", "DH", "SHA-224"),
                "o/e": java("org.apache.xml.security.algorithms", "Ed25519", "MD5"),
                "o/f": java("org.conscrypt", "X25519", "SHA-1"),
            })
            rows = extract(datasets, raw, rule_findings={}, log=lambda *_: None)
            self.assertEqual({"o/b"}, {r["repo"] for r in rows})

    def test_학습_세트에는_규칙_참고를_붙인다(self):
        with tempfile.TemporaryDirectory() as d:
            datasets, raw = make_dataset(Path(d), {"o/a": JAVA_RSA}, {"o/a": "train"})
            findings = {"o__a/src/A.java": [{"line": 4, "end_line": 4, "label": "VULNERABLE", "suppressed": False}]}
            rows = extract(datasets, raw, rule_findings=findings, log=lambda *_: None)
            hints = json.loads((raw / "_work" / "rules.json").read_text())
            by_api = {r["api"]: hints[r["id"]] for r in rows}
            self.assertEqual({"KeyPairGenerator": "VULNERABLE", "MessageDigest": "NONE"}, by_api)

    def test_같은_원본_파일의_다른_버전을_가진_저장소는_같은_쪽에_넣는다(self):
        tr = next(f"o/r{i}" for i in range(100) if split_of(f"o/r{i}") == "train")
        te = next(f"o/r{i}" for i in range(100) if split_of(f"o/r{i}") == "test")
        te2 = next(f"o/r{i}" for i in range(100) if split_of(f"o/r{i}") == "test" and f"o/r{i}" != te)
        v1 = JAVA_RSA.replace(b"class A {", b"class A {\n" + b"".join(
            f"    static final String NAME_{n} = \"value number {n}\";\n".encode() for n in range(6)))
        v2 = v1.replace(b'"SHA-256"', b'"SHA-512"').replace(b"return Key", b"KeyPair k = null;\n        return Key")
        unrelated = b"class A {\n    byte[] h() throws Exception {\n        return MessageDigest.getInstance(\"MD5\").digest(new byte[0]);\n    }\n}\n"
        with tempfile.TemporaryDirectory() as d:
            datasets, raw = make_dataset(Path(d), {tr: v1, te: v2, te2: unrelated})
            files = [{"repo": r, "path": "src/A.java", "blob_sha": ""} for r in (tr, te, te2)]
            self.assertEqual([{tr, te}], related_repos(raw, files))  # 이름이 같아도 내용이 다르면 묶지 않는다
            rows = extract(datasets, raw, rule_findings={}, log=lambda *_: None)
            self.assertEqual({"train"}, {r["split"] for r in rows if r["repo"] in (tr, te)})  # 하나라도 학습이면 학습
            self.assertEqual({"test"}, {r["split"] for r in rows if r["repo"] == te2})
        sources = {tr: {"split": ""}, "o/fixed": {"split": "test"}}
        self.assertEqual({tr: "test", "o/fixed": "test"}, assign_splits(sources, [{tr, "o/fixed"}]))  # 고정 분할을 따른다
        self.assertEqual({tr: "train"}, assign_splits({tr: {"split": ""}}, []))

    def test_내용이_같은_파일은_이름이_달라도_묶는다(self):
        files = [{"repo": "o/a", "path": "x/A.java", "blob_sha": "b1"}, {"repo": "o/b", "path": "y/B.java", "blob_sha": "b1"},
                 {"repo": "o/c", "path": "z/C.java", "blob_sha": "b2"}]
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual([{"o/a", "o/b"}], related_repos(Path(d), files))

    def test_분할은_저장소_이름으로_정해지고_약_20퍼센트(self):
        self.assertEqual(split_of("o/a"), split_of("o/a"))
        self.assertEqual("test", split_of("o/a", "test"))
        share = sum(split_of(f"owner/repo{i}") == "test" for i in range(2000)) / 2000
        self.assertTrue(0.17 < share < 0.23, share)

    def test_규칙_결과는_여러_줄_결과도_덮는다(self):
        f = {"x": [{"line": 3, "end_line": 5, "label": "REVIEW", "suppressed": False},
                   {"line": 9, "end_line": 9, "label": "VULNERABLE", "suppressed": True}]}
        self.assertEqual("REVIEW", rule_hint(f, "x", 4))
        self.assertEqual("SUPPRESSED", rule_hint(f, "x", 9))
        self.assertEqual("NONE", rule_hint(f, "x", 7))
        self.assertEqual("NONE", rule_hint(f, "y", 4))


class ScannerFindingsTest(unittest.TestCase):
    """data/raw는 .gitignore에 있어 저장소 안에서는 Semgrep이 보지 않으므로, 밖으로 복사해서 검사해야 한다."""

    def test_raw_밖의_임시_폴더에_java만_복사해서_검사한다(self):
        with tempfile.TemporaryDirectory() as d:
            raw = Path(d) / "raw"
            (raw / "o__a" / "src").mkdir(parents=True)
            (raw / "o__a" / "src" / "A.java").write_bytes(JAVA_RSA)
            (raw / "o__sdk.java" / "src").mkdir(parents=True)  # 이름이 .java로 끝나는 저장소(폴더)
            (raw / "_work").mkdir()
            (raw / "_work" / "X.java").write_text("class X {}")
            (raw / "o__a" / "README.md").write_text("x")
            seen = {}

            def fake_scan(target):
                seen["target"] = target
                seen["files"] = sorted(str(p.relative_to(target)) for p in target.rglob("*") if p.is_file())
                f = mock.Mock(file="o__a/src/A.java", line=4, end_line=4, label="VULNERABLE", suppressed=False)
                return mock.Mock(files_scanned=1, findings=[f])

            with mock.patch("scanner.core.scan", fake_scan):
                out = scanner_findings(raw)
            self.assertFalse(seen["target"].resolve().is_relative_to(raw.resolve()))
            self.assertEqual(["o__a/src/A.java"], seen["files"])
            self.assertEqual({"o__a/src/A.java": [{"line": 4, "end_line": 4, "label": "VULNERABLE",
                                                   "suppressed": False}]}, out)

    def test_복사했는데_검사한_파일이_0개면_오류(self):
        with tempfile.TemporaryDirectory() as d:
            raw = Path(d) / "raw"
            (raw / "o__a").mkdir(parents=True)
            (raw / "o__a" / "A.java").write_bytes(JAVA_RSA)
            with mock.patch("scanner.core.scan", lambda t: mock.Mock(files_scanned=0, findings=[])):
                with self.assertRaises(RuntimeError):
                    scanner_findings(raw)

    @unittest.skipUnless(shutil.which("semgrep"), "semgrep 없음")
    def test_실제_Semgrep으로_규칙_결과를_얻는다(self):
        with tempfile.TemporaryDirectory() as d:
            raw = Path(d) / "raw"
            (raw / "o__a" / "src").mkdir(parents=True)
            (raw / "o__a" / "src" / "A.java").write_bytes(JAVA_RSA)
            out = scanner_findings(raw)
            self.assertEqual("VULNERABLE", rule_hint(out, "o__a/src/A.java", 4))
            self.assertEqual("NONE", rule_hint(out, "o__a/src/A.java", 7))  # SHA-256


class LabelServerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.datasets, raw = make_dataset(d, {"o/a": JAVA_RSA, "o/t": JAVA_RSA.replace(b"A", b"B")},
                                          {"o/a": "train", "o/t": "test"})
        findings = {"o__a/src/A.java": [{"line": 4, "end_line": 4, "label": "VULNERABLE", "suppressed": False}],
                    "o__t/src/A.java": [{"line": 4, "end_line": 4, "label": "VULNERABLE", "suppressed": False}]}
        extract(self.datasets, raw, rule_findings=findings, log=lambda *_: None)
        self.store = Store(self.datasets, raw, "B")
        self.httpd = HTTPServer(("127.0.0.1", 0), None)
        self.port = self.httpd.server_address[1]
        self.httpd.RequestHandlerClass = make_handler(self.store, self.port)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp.cleanup()

    def req(self, path, data=None, headers=None):
        h = {"Host": f"127.0.0.1:{self.port}"}
        if data is not None:
            h.update({"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{self.port}"})
        h.update(headers or {})
        r = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", headers=h,
                                   data=None if data is None else json.dumps(data).encode())
        try:
            with urllib.request.urlopen(r) as resp:
                return resp.status, json.loads(resp.read() or b"null") if "json" in resp.headers["Content-Type"] else resp.read()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read())

    def test_시험_세트는_규칙_결과를_아예_보내지_않는다(self):
        _, d = self.req("/api/next?split=test")
        self.assertTrue(d["item"]["blind"])
        self.assertIsNone(d["item"]["rule"])
        _, d = self.req("/api/next?split=train")
        self.assertFalse(d["item"]["blind"])
        self.assertIn(d["item"]["rule"], ("VULNERABLE", "NONE"))

    def test_규칙_파일에_시험_세트가_섞여도_화면에는_보내지_않는다(self):
        test_ids = [c["id"] for c in self.store.candidates if c["split"] == "test"]
        self.store.rules.update({i: "VULNERABLE" for i in test_ids})  # extract가 실수로 넣었다고 가정
        for i in test_ids:
            _, d = self.req(f"/api/item?id={i}")
            self.assertIsNone(d["item"]["rule"])

    def test_라벨하면_파일에_저장되고_다음_후보로_간다(self):
        _, first = self.req("/api/next?split=train")
        cid = first["item"]["id"]
        status, d = self.req("/api/label", {"id": cid, "label": "VULNERABLE", "note": "  RSA \n키 생성 "})
        self.assertEqual(200, status)
        self.assertEqual("RSA 키 생성", d["saved"]["note"])
        self.assertEqual(1, d["stats"]["train"]["labeled"])
        text = (self.datasets / "labels" / "B.csv").read_text(encoding="utf-8")
        self.assertIn(f"{cid},VULNERABLE,,RSA 키 생성,B,", text)
        _, nxt = self.req(f"/api/next?split=train&after={cid}")
        self.assertNotEqual(cid, nxt["item"]["id"])
        # 다시 열어도 라벨이 남아 있다
        again = Store(self.datasets, self.store.snippets and Path(self.tmp.name) / "raw", "B")
        self.assertEqual("VULNERABLE", again.labels[cid]["label"])

    def test_잘못된_라벨과_이유_없는_EXCLUDE와_이유_유형_없는_SAFE는_거부(self):
        _, first = self.req("/api/next?split=train")
        cid = first["item"]["id"]
        self.assertEqual(400, self.req("/api/label", {"id": cid, "label": "MAYBE"})[0])
        self.assertEqual(400, self.req("/api/label", {"id": cid, "label": "EXCLUDE", "note": " "})[0])
        self.assertEqual(400, self.req("/api/label", {"id": cid, "label": "SAFE"})[0])
        self.assertEqual(400, self.req("/api/label", {"id": cid, "label": "SAFE", "safe_reason": "maybe"})[0])
        self.assertEqual(400, self.req("/api/label", {"id": cid, "label": "VULNERABLE", "safe_reason": "value"})[0])
        self.assertEqual(404, self.req("/api/label", {"id": "nope", "label": "SAFE"})[0])
        self.assertFalse((self.datasets / "labels" / "B.csv").exists())

    def test_다른_사이트에서_온_요청은_거부(self):
        _, first = self.req("/api/next?split=train")
        cid = first["item"]["id"]
        evil = {"Origin": "http://evil.example"}
        self.assertEqual(403, self.req("/api/label", {"id": cid, "label": "SAFE"}, evil)[0])
        self.assertEqual(403, self.req("/api/next", headers={"Host": "evil.example"})[0])
        self.assertEqual(415, self.req("/api/label", {"id": cid, "label": "SAFE"}, {"Content-Type": "text/plain"})[0])

    def test_SAFE는_이유_유형과_함께_저장된다(self):
        _, first = self.req("/api/next?split=train")
        status, d = self.req("/api/label", {"id": first["item"]["id"], "label": "SAFE", "safe_reason": "value"})
        self.assertEqual((200, "value"), (status, d["saved"]["safe_reason"]))
        _, again = self.req(f"/api/item?id={first['item']['id']}")
        self.assertEqual("value", again["item"]["label"]["safe_reason"])
        for r in SAFE_REASONS:  # 화면에 이유 유형마다 버튼이 있다
            self.assertIn(f'data-l="SAFE" data-r="{r}"', PAGE)

    def test_화면은_코드를_textContent로만_넣는다(self):
        status, page = self.req("/")
        self.assertEqual(200, status)
        self.assertNotIn(b"innerHTML", page)

    def test_단축키는_조합키와_누르고_있기를_무시한다(self):
        # Ctrl·Cmd+숫자(탭 이동)나 키를 누르고 있어 반복되는 입력으로 라벨이 저장되지 않게 한다
        handler = PAGE[PAGE.index("addEventListener('keydown'"):]
        handler = handler[:handler.index("});")]
        for guard in ("e.ctrlKey", "e.metaKey", "e.altKey", "e.repeat"):
            self.assertIn(guard, handler)


class AgreementTest(unittest.TestCase):
    def test_kappa(self):
        self.assertEqual(1.0, kappa([("A", "A"), ("B", "B")]))
        self.assertAlmostEqual(0.0, kappa([("A", "A"), ("A", "B"), ("B", "A"), ("B", "B")]))
        self.assertIsNone(kappa([]))
        self.assertEqual(1.0, kappa([("A", "A")]))

    def test_교차_확인과_최종_라벨(self):
        with tempfile.TemporaryDirectory() as d:
            datasets, raw = make_dataset(Path(d), {"o/a": JAVA_RSA, "o/t": JAVA_RSA.replace(b"A", b"B")},
                                         {"o/a": "train", "o/t": "test"})
            rows = extract(datasets, raw, rule_findings={}, log=lambda *_: None)
            train = [r["id"] for r in rows if r["split"] == "train"]
            test = [r["id"] for r in rows if r["split"] == "test"]
            a, b = Store(datasets, raw, "A"), Store(datasets, raw, "B")
            a.save(train[0], "VULNERABLE", "")
            a.save(test[0], "VULNERABLE", "")
            b.save(test[0], "VULNERABLE", "")
            a.save(test[1], "SAFE", "", "algorithm")
            b.save(test[1], "REVIEW", "애매")
            b.save(train[0], "SAFE", "", "value")  # 학습 세트는 한쪽 일치율에 넣지 않는다(split=test)
            r = agree(datasets, "A", "B", split="test")
            self.assertEqual(2, r["both"])
            self.assertEqual(0.5, r["agreement"])
            self.assertEqual([test[1]], [x["id"] for x in r["disagreements"]])
            self.assertEqual([], r["safe_reason_disagreements"])  # 라벨이 다른 것은 위 목록에만
            self.assertEqual(3, agree(datasets, "A", "B")["both"])
            out = finalize(datasets, train=["A"], test=["A", "B"])
            self.assertEqual(1, out["pending"])  # 불일치는 resolved.csv가 있어야 들어감
            self.assertEqual({"test/VULNERABLE": 1, "train/VULNERABLE": 1}, out["counts"])  # 학습 세트는 A 것만
            C.write_csv(datasets / "labels" / "resolved.csv",
                        [{"id": test[1], "label": "SAFE", "safe_reason": "algorithm", "note": "합의"}],
                        ["id", "label", "safe_reason", "note"])
            self.assertEqual(0, finalize(datasets, train=["A"], test=["A", "B"])["pending"])
            final = (datasets / "labels.csv").read_text(encoding="utf-8")
            self.assertIn("SAFE,algorithm,test", final)
            self.assertIn("resolved", final)
            self.assertNotIn("getInstance", final)

    def test_둘_다_SAFE인데_이유가_다르면_id를_보여_주고_finalize는_보류한다(self):
        with tempfile.TemporaryDirectory() as d:
            datasets, raw = make_dataset(Path(d), {"o/t": JAVA_RSA}, {"o/t": "test"})
            cid = extract(datasets, raw, rule_findings={}, log=lambda *_: None)[0]["id"]
            Store(datasets, raw, "A").save(cid, "SAFE", "", "value")
            Store(datasets, raw, "B").save(cid, "SAFE", "메모", "algorithm")
            r = agree(datasets, "A", "B", split="test")
            self.assertEqual(1.0, r["agreement"])  # 관문(라벨 일치율)에는 일치로 센다
            self.assertEqual([], r["disagreements"])
            self.assertEqual([{"id": cid, "A": "value", "B": "algorithm", "A_note": "", "B_note": "메모"}],
                             r["safe_reason_disagreements"])
            self.assertEqual(1, finalize(datasets, train=["A"], test=["A", "B"])["pending"])

    def test_시험_세트는_시험_담당_라벨만_쓰고_Claude_라벨은_넣지_않는다(self):
        with tempfile.TemporaryDirectory() as d:
            datasets, raw = make_dataset(Path(d), {"o/t": JAVA_RSA}, {"o/t": "test"})
            rows = extract(datasets, raw, rule_findings={}, log=lambda *_: None)
            Store(datasets, raw, "claude").save(rows[0]["id"], "SAFE", "", "algorithm")
            self.assertEqual({"rows": 0, "pending": 0, "counts": {}},
                             finalize(datasets, train=["claude"], test=["B"]))
            Store(datasets, raw, "B").save(rows[0]["id"], "VULNERABLE", "")  # 교차 확인 전이라도 한 사람 라벨이면 넣는다
            self.assertEqual({"rows": 1, "pending": 0, "counts": {"test/VULNERABLE": 1}},
                             finalize(datasets, train=["claude"], test=["B", "C"]))
            Store(datasets, raw, "C").save(rows[0]["id"], "REVIEW", "")
            self.assertEqual(1, finalize(datasets, train=["claude"], test=["B", "C"])["pending"])
            with self.assertRaises(ValueError):
                finalize(datasets, train=["claude"], test=[])


class ReviewTest(unittest.TestCase):
    def test_규칙과_다른가(self):
        self.assertFalse(differs_from_rule("VULNERABLE", "VULNERABLE"))
        self.assertTrue(differs_from_rule("VULNERABLE", "NONE"))
        self.assertTrue(differs_from_rule("SAFE", "REVIEW"))
        self.assertFalse(differs_from_rule("SAFE", "SUPPRESSED"))
        self.assertFalse(differs_from_rule("SAFE", None))

    def test_묶음마다_REVIEW·규칙과_다른_것은_모두_나머지는_무작위로_뽑는다(self):
        with tempfile.TemporaryDirectory() as d:
            repos = {f"o/a{n}": JAVA_RSA.replace(b'"RSA"', f'"RSA{n}"'.encode()).replace(b'"SHA-256"', f'"SHA-{n}"'.encode())
                     for n in range(10)}
            datasets, raw = make_dataset(Path(d), {**repos, "o/t": JAVA_RSA}, {**{r: "train" for r in repos}, "o/t": "test"},
                                         {r: f"src/A{n}.java" for n, r in enumerate(repos)})
            rows = extract(datasets, raw, rule_findings={}, log=lambda *_: None)
            st = Store(datasets, raw, "claude")
            train = [r["id"] for r in rows if r["split"] == "train"]
            test = [r["id"] for r in rows if r["split"] == "test"]
            st.rules.update({i: "NONE" for i in train})
            st.rules[train[0]] = "VULNERABLE"
            for i in train:
                st.save(i, "SAFE", "", "algorithm")
            st.save(train[1], "REVIEW", "인자")
            st.save(train[2], "VULNERABLE", "")  # 규칙은 NONE
            st.save(test[0], "VULNERABLE", "")  # 시험 세트 라벨은 검수 묶음에 넣지 않는다
            with mock.patch("labeling.review.Store", lambda *a: st):
                out = new_batch(datasets, raw, "claude")
                self.assertEqual(1, out["batch"])
                self.assertEqual(20, out["labels"])
                self.assertEqual({"EXCLUDE": 0, "REVIEW": 1, "rule": 2, "random": 3}, out["by_pick"])  # train[0]도 규칙과 다름
                log = C.read_csv(review_path(datasets, "claude"))
                self.assertEqual(set(train), {r["id"] for r in log})
                md = (raw / "_work" / "review-claude-1.md").read_text(encoding="utf-8")
                self.assertIn("**REVIEW** — 인자", md)
                self.assertIn(">>", md)
                self.assertEqual({"batch": None, "labels": 0}, new_batch(datasets, raw, "claude"))  # 새 라벨이 없으면 없음
                again = [r["pick"] for r in log]
            # 같은 묶음을 다시 뽑아도 같은 표본
            review_path(datasets, "claude").unlink()
            with mock.patch("labeling.review.Store", lambda *a: st):
                new_batch(datasets, raw, "claude")
            self.assertEqual(again, [r["pick"] for r in C.read_csv(review_path(datasets, "claude"))])


class QueueTest(unittest.TestCase):
    def test_묶음을_돌아가며_섞고_언제나_같은_순서(self):
        cands = [{"id": f"i{n}", "kind": "call", "api": "Cipher", "arg": "literal"} for n in range(5)]
        cands += [{"id": f"j{n}", "kind": "literal", "api": "literal:RSA", "arg": ""} for n in range(2)]
        order = queue_order(cands)
        self.assertEqual(order, queue_order(list(reversed(cands))))
        self.assertEqual(7, len(set(order)))
        self.assertTrue(any(o.startswith("j") for o in order[:2]))  # 처음 두 개 안에 두 묶음이 다 나옴

    def test_한_저장소가_앞쪽을_차지하지_않는다(self):
        cands = [{"id": f"big{n}", "kind": "call", "api": f"A{n % 4}", "arg": "", "repo": "o/big"} for n in range(20)]
        cands += [{"id": f"s{n}", "kind": "call", "api": f"A{n % 4}", "arg": "", "repo": f"o/s{n}"} for n in range(6)]
        order = queue_order(cands, per_repo=2)
        self.assertEqual(26, len(order))
        self.assertEqual(2, sum(o.startswith("big") for o in order[:8]))  # 다른 저장소가 다 나온 뒤에 더 나온다
        self.assertEqual(order, queue_order(list(reversed(cands)), per_repo=2))


if __name__ == "__main__":
    unittest.main()
