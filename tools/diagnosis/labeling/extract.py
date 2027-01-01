"""받은 파일에서 라벨 후보를 뽑는다(호출 위치 1건 = 후보 1건).

- 후보는 규칙과 상관없이 javasrc가 넓게 찾는다
- 같은 메서드(공백만 다름)의 같은 자리는 하나만 남긴다. 시험 세트에 있는 코드는 학습에서 뺀다(README 6절)
- 학습·시험은 저장소 단위로 나눈다. 같은 저장소의 코드가 양쪽에 들어가지 않게 한다.
  같은 원본 파일(다른 버전 포함)을 가진 저장소끼리는 묶어서 같은 쪽에 넣는다
- 시험 세트(blind)는 라벨 화면에서 규칙 결과를 보여 주지 않는다. 사람이 라벨한다(README 1절 "라벨 담당")

결과
- datasets/candidates.csv: 위치와 분할만(코드와 규칙 결과는 없음. 저장소에 올림)
- data/raw/_work/snippets.jsonl: 메서드 코드(올리지 않음)
- data/raw/_work/rules.json: 학습 세트 후보의 규칙 결과(라벨 화면의 참고용. 올리지 않음)
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from pathlib import Path

from labeling.collect import raw_path, read_csv, write_csv
from labeling.javasrc import CALL_APIS, JavaFile

_SHAPE_APIS = set(CALL_APIS) | {"getInstance"}

TEST_PERCENT = 20  # 저장소 단위로 시험 세트에 넣는 비율(README 6절)

# 플랫폼·암호 라이브러리 소스의 사본(JDK, Android, Bouncy Castle 등). 암호를 "쓰는" 코드가 아니라 "구현한" 코드라
# 라벨 기준(1절)에 맞지 않고, 저장소 라이선스와 원본 라이선스(JDK는 GPL)가 다를 수 있어 뺀다.
# org.jcp.xml.dsig는 JDK의 XML 서명 구현(java.xml.crypto 모듈), org.apache.xml.security는 그 원본(Apache Santuario),
# org.conscrypt는 Android의 암호 라이브러리다(2026-12-01 학습 세트 라벨 중 발견해 추가)
LIBRARY_PACKAGES = ("java.", "javax.", "sun.", "com.sun.", "jdk.", "android.", "com.android.", "dalvik.", "libcore.",
                    "org.apache.harmony.", "org.openjdk.", "org.bouncycastle.", "org.spongycastle.",
                    "org.jcp.xml.dsig.", "org.apache.xml.security.", "org.conscrypt.")
_PACKAGE = re.compile(r"^\s*package\s+([\w.]+)\s*;", re.M)


def library_copy(jf: JavaFile) -> bool:
    m = _PACKAGE.search(jf.code)
    return bool(m) and (m.group(1) + ".").startswith(LIBRARY_PACKAGES)

CANDIDATE_FIELDS = ["id", "repo", "commit", "path", "line", "kind", "api", "arg", "scope", "start_line", "end_line",
                    "method_hash", "split", "blind", "license", "duplicates"]


def split_of(repo: str, fixed: str = "") -> str:
    if fixed:
        return fixed
    bucket = int(hashlib.sha256(repo.encode()).hexdigest(), 16) % 100
    return "test" if bucket < TEST_PERCENT else "train"


SIMILAR_SHARE = 0.5  # 이름이 같은 두 파일에서 짧은 쪽 줄의 이 비율 이상이 같으면 같은 원본의 다른 버전으로 본다
_MIN_LINE = 8  # 공백을 뺀 길이가 이보다 짧은 줄(괄호, return; 등)은 비교하지 않는다
_MIN_SHARED = 5


def related_repos(raw_dir: Path, files: list[dict]) -> list[set[str]]:
    """같은 원본 파일을 가진 저장소 묶음. 내용이 같거나(blob), 이름이 같고 줄이 많이 겹치는 파일이 있으면 묶는다.
    포크가 아닌 복사본(Tomcat 소스 사본, wycheproof 사본 등)은 버전이 달라 메서드 중복 제거에 안 걸리기 때문이다."""
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        parent[find(a)] = find(b)

    by_blob: dict[str, list[str]] = defaultdict(list)
    by_name: dict[str, list[dict]] = defaultdict(list)
    for f in files:
        if f.get("blob_sha"):
            by_blob[f["blob_sha"]].append(f["repo"])
        by_name[f["path"].rsplit("/", 1)[-1]].append(f)
    for repos in by_blob.values():
        for r in repos[1:]:
            union(repos[0], r)

    cache: dict[tuple[str, str], set[str]] = {}

    def lines(f: dict) -> set[str]:
        key = (f["repo"], f["path"])
        if key not in cache:
            p = raw_path(raw_dir, f["repo"], f["path"])
            text = p.read_text(encoding="utf-8", errors="replace") if p.exists() else ""
            cache[key] = {s for s in (_norm(t) for t in text.split("\n")) if len(s) > _MIN_LINE}
        return cache[key]

    for group in by_name.values():
        for i, a in enumerate(group):
            for b in group[i + 1:]:
                if a["repo"] == b["repo"] or find(a["repo"]) == find(b["repo"]):
                    continue
                la, lb = lines(a), lines(b)
                shared = len(la & lb)
                if la and lb and shared >= _MIN_SHARED and shared / min(len(la), len(lb)) >= SIMILAR_SHARE:
                    union(a["repo"], b["repo"])

    groups: dict[str, set[str]] = defaultdict(set)
    for r in parent:
        groups[find(r)].add(r)
    return [g for g in groups.values() if len(g) > 1]


def assign_splits(sources: dict[str, dict], families: list[set[str]]) -> dict[str, str]:
    """저장소별 분할. 묶음은 한쪽에 모은다.
    - 고정 분할(CryptoAPI-Bench는 시험)이 있으면 묶음의 나머지도 그쪽으로(고정끼리 다르면 각자 고정을 따른다)
    - 아니면 묶음 중 하나라도 학습이면 모두 학습. 사람이 이미 본 학습 쪽 코드가 시험으로 옮겨 가지 않게 한다"""
    split = {repo: split_of(repo, s.get("split", "")) for repo, s in sources.items()}
    for fam in families:
        members = [r for r in fam if r in sources]
        fixed = {sources[r].get("split", "") for r in members} - {""}
        target = ("test" if "test" in fixed else "train") if fixed else (
            "train" if any(split[r] == "train" for r in members) else "test")
        for r in members:
            if not sources[r].get("split"):
                split[r] = target
    return split


def candidate_id(repo: str, commit: str, path: str, line: int, kind: str, api: str) -> str:
    return hashlib.sha256(f"{repo}|{commit}|{path}|{line}|{kind}|{api}".encode()).hexdigest()[:12]


def _arg_kind(jf: JavaFile, line: int, kind: str) -> str:
    """호출의 첫 인자가 문자열 상수인지(literal) 식인지(expr). 라벨 순서를 고르게 섞는 데만 쓴다."""
    if kind not in ("call", "bc"):
        return ""
    text = jf.lines[line - 1]
    m = re.search(r"getInstance\s*\(\s*(\S)?|new\s+[\w.]+\s*\(\s*(\S)?", text)
    if not m:
        return "expr"
    first = m.group(1) or m.group(2)
    if first is None:  # 인자가 다음 줄에 있음
        nxt = jf.lines[line].lstrip() if line < len(jf.lines) else ""
        first = nxt[:1]
    return "literal" if first == '"' else ("none" if first == ")" else "expr")


def extract(datasets_dir: Path, raw_dir: Path, rule_findings: dict[str, list[dict]] | None = None,
            log=print) -> list[dict]:
    """rule_findings: {data/raw 기준 상대 경로: [{line, end_line, label, suppressed}]}. 없으면 규칙 결과를 붙이지 않는다."""
    sources = {r["repo"]: r for r in read_csv(datasets_dir / "sources.csv")}
    files = read_csv(datasets_dir / "files.csv")
    rows: list[dict] = []
    snippets: dict[str, dict] = {}
    skipped_library = 0
    shapes: dict[str, str] = {}
    families = related_repos(raw_dir, [f for f in files if f["repo"] in sources])
    splits = assign_splits(sources, families)
    moved = sum(splits[r] != split_of(r, sources[r].get("split", "")) for r in sources)
    log(f"같은 원본 파일을 가진 저장소 묶음 {len(families)}개, 묶음 때문에 분할이 바뀐 저장소 {moved}개")
    for f in files:
        src_meta = sources.get(f["repo"])
        path = raw_path(raw_dir, f["repo"], f["path"])
        if not src_meta or not path.exists():
            continue
        jf = JavaFile(path.read_text(encoding="utf-8", errors="replace"))
        if library_copy(jf):
            skipped_library += 1
            continue
        split = splits[f["repo"]]
        for c in jf.candidates():
            s = jf.snippet(c.line)
            cid = candidate_id(f["repo"], src_meta["commit"], f["path"], c.line, c.kind, c.api)
            rows.append({
                "id": cid, "repo": f["repo"], "commit": src_meta["commit"], "path": f["path"], "line": c.line,
                "kind": c.kind, "api": c.api, "arg": _arg_kind(jf, c.line, c.kind), "scope": s.scope,
                "start_line": s.start_line, "end_line": s.end_line,
                # 같은 메서드 안의 같은 자리인지 보려고 메서드 시작 기준 줄 위치를 함께 쓴다
                "method_hash": hashlib.sha256(
                    f"{_norm(s.text)}|{c.line - s.start_line}|{c.kind}|{c.api}".encode()).hexdigest()[:16],
                "split": split, "blind": "true" if split == "test" else "false",
                "license": src_meta["license"],
            })
            snippets[cid] = {"text": s.text, "start_line": s.start_line, "line": c.line}
            shapes[cid] = code_shape(s.text, c.line - s.start_line, c.kind, c.api)

    kept = _dedup(rows)
    # 이름만 바꾼 사본: 시험 세트와 모양이 같은 학습 후보는 뺀다(학습에서 본 것을 시험에서 다시 보지 않게)
    test_shapes = {shapes[r["id"]] for r in kept if r["split"] == "test"}
    near = [r for r in kept if r["split"] == "train" and shapes[r["id"]] in test_shapes]
    kept = [r for r in kept if not (r["split"] == "train" and shapes[r["id"]] in test_shapes)]
    log(f"이름만 다르고 시험 세트와 모양이 같은 학습 후보 {len(near)}개 제외")
    log(f"플랫폼·라이브러리 소스 사본 {skipped_library}개 파일 제외")
    log(f"후보 {len(rows)}개 → 중복 제거 {len(kept)}개 "
        f"(학습 {sum(r['split'] == 'train' for r in kept)}, 시험 {sum(r['split'] == 'test' for r in kept)})")
    kept.sort(key=lambda r: (r["repo"], r["path"], int(r["line"]), r["kind"], r["api"]))
    write_csv(datasets_dir / "candidates.csv", kept, CANDIDATE_FIELDS)

    work = raw_dir / "_work"
    work.mkdir(parents=True, exist_ok=True)
    with (work / "snippets.jsonl").open("w", encoding="utf-8") as out:
        for r in kept:
            out.write(json.dumps({"id": r["id"], **snippets[r["id"]]}, ensure_ascii=False) + "\n")
    if rule_findings is not None:
        hints = {}
        for r in kept:
            if r["blind"] == "true":
                continue  # 시험 세트는 규칙 결과를 화면에 넘기지 않는다
            hints[r["id"]] = rule_hint(rule_findings, f"{r['repo'].replace('/', '__')}/{r['path']}", int(r["line"]))
        (work / "rules.json").write_text(json.dumps(hints, ensure_ascii=False), encoding="utf-8")
    return kept


def _norm(text: str) -> str:
    return re.sub(r"\s+", "", text)


_JAVA_KEYWORDS = set("""abstract assert boolean break byte case catch char class const continue default do double else enum
extends final finally float for goto if implements import instanceof int interface long native new package private
protected public return short static strictfp super switch synchronized this throw throws transient try void volatile
while var record true false null""".split())
_TOKEN = re.compile(r'"(?:\\.|[^"\\])*"|[A-Za-z_$][\w$]*|\d+|\S')


def code_shape(text: str, rel_line: int, kind: str, api: str) -> str:
    """이름(변수·메서드·클래스)만 ID로 바꾼 모양. 이름만 바꾼 사본을 같은 것으로 본다.
    문자열·숫자·키워드·암호 API 이름·기호와 호출 줄 위치는 그대로 둔다."""
    out = [kind, api]
    for k, line in enumerate(text.split("\n")):
        if k == rel_line:
            out.append("@@")
        for t in _TOKEN.findall(line):
            if t[0].isalpha() or t[0] in "_$":
                out.append(t if t in _JAVA_KEYWORDS or t in _SHAPE_APIS else "ID")
            else:
                out.append(t)
    return hashlib.sha256(" ".join(out).encode("utf-8")).hexdigest()[:16]


def _dedup(rows: list[dict]) -> list[dict]:
    """같은 코드는 하나만. 시험 세트에 있으면 시험 쪽 하나를 남기고 학습 쪽은 뺀다."""
    groups: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        groups[r["method_hash"]].append(r)
    kept = []
    for group in groups.values():
        group.sort(key=lambda r: (r["split"] != "test", r["repo"], r["path"], int(r["line"])))
        first = dict(group[0])
        first["duplicates"] = len(group) - 1
        kept.append(first)
    return kept


def rule_hint(findings: dict[str, list[dict]], rel: str, line: int) -> str:
    """그 줄을 덮는 규칙 결과. 없으면 NONE(규칙은 아무 말도 하지 않음)."""
    for f in findings.get(rel, []):
        if int(f["line"]) <= line <= int(f.get("end_line") or f["line"]):
            return "SUPPRESSED" if f.get("suppressed") else f["label"]
    return "NONE"


def scanner_findings(raw_dir: Path) -> dict[str, list[dict]]:
    """우리 스캐너로 받은 코드 전체를 한 번 검사한다(학습 세트 참고용).

    data/raw는 .gitignore에 있어서, 저장소 안에서 그대로 검사하면 Semgrep이 파일을 하나도 보지 않는다
    (Semgrep 1.186.0에서 확인). 그래서 저장소 밖 임시 폴더에 .java만 복사해서 검사한다.
    """
    import shutil
    import tempfile

    from scanner.core import scan  # Semgrep이 필요하므로 여기서만 부른다

    with tempfile.TemporaryDirectory(prefix="pqc-scan-") as tmp:
        copied = 0
        for src in raw_dir.rglob("*.java"):
            rel = src.relative_to(raw_dir)
            # 저장소 이름이 .java로 끝나면 폴더도 걸린다(예: popbill.sdk.java)
            if rel.parts[0] == "_work" or not src.is_file():
                continue
            dest = Path(tmp) / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest)
            copied += 1
        report = scan(Path(tmp))
    if copied and report.files_scanned == 0:
        raise RuntimeError("Semgrep이 파일을 하나도 검사하지 않음(무시 규칙 확인 필요)")
    by_file: dict[str, list[dict]] = defaultdict(list)
    for f in report.findings:
        by_file[f.file].append({"line": f.line, "end_line": f.end_line, "label": f.label, "suppressed": f.suppressed})
    return dict(by_file)
