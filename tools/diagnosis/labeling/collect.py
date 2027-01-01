"""GitHub에서 라벨 후보가 될 Java 파일을 모은다(datasets/README.md 4절).

1. 코드 검색(검색어 하나씩, 검색어당 최대 1,000개)
2. 저장소 확인(GraphQL로 묶어서): 허용 라이선스(MIT, Apache-2.0, BSD)이고 포크가 아닌 것만. 기본 브랜치의 커밋을 고정
3. 받기: 고정한 커밋의 파일만 raw.githubusercontent.com에서 받는다(저장소 전체를 받지 않음)

결과
- datasets/sources.csv: 저장소, 커밋, 라이선스(저장소에 올림)
- datasets/files.csv: 저장소, 파일 경로, 검색어, 받은 파일의 blob 해시(저장소에 올림)
- data/raw/<owner>__<repo>/<path>: 받은 코드(.gitignore, 올리지 않음)

Semgrep이 기본으로 건너뛰는 폴더(test, tests, vendor, build, dist, node_modules 등)의 파일은 받지 않는다.
규칙이 보지 않는 범위를 후보에 넣으면 규칙이 놓친 것처럼 세어지기 때문이다(Semgrep 1.186.0에서 직접 확인).
"""

from __future__ import annotations

import csv
import hashlib
import json
import subprocess
import sys
import time
import urllib.request
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

ALLOWED_LICENSES = {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause"}

# README 3절의 검색어 + 알고리즘이 실행 중에 정해지는 코드(REVIEW)와 안전한 암호(SAFE)가 섞인 파일을 찾는 검색어
DEFAULT_QUERIES = [
    "KeyPairGenerator getInstance RSA",
    "KeyPairGenerator getInstance EC",
    "KeyPairGenerator getInstance DSA",
    "KeyAgreement getInstance ECDH",
    "KeyAgreement getInstance DH",
    "Signature getInstance SHA256withRSA",
    "Signature getInstance SHA256withECDSA",
    "KeyPairGenerator getInstance Ed25519",
    "Signature getInstance getAlgorithm",
    "KeyFactory getInstance keyAlgorithm",
    "Cipher getInstance transformation",
    "Cipher getInstance AES/GCM/NoPadding",
]

# 숨긴 시험 세트로만 쓰는 공개 벤치마크(README 6절). 커밋은 README 2절에서 확인한 것
FIXED_SOURCES = [
    {"repo": "CryptoAPI-Bench/CryptoAPI-Bench", "commit_prefix": "e6b6b50", "split": "test"},
]

USER_AGENT = "pqc-diagnosis-dataset"  # 개인 정보를 넣지 않는다

Runner = Callable[[list[str]], str]  # gh 명령을 실행하고 표준 출력을 돌려준다(시험에서 바꿔 끼움)
Fetcher = Callable[[str], bytes]  # URL을 받아 내용을 돌려준다


def gh(args: list[str]) -> str:
    proc = subprocess.run(["gh", *args], capture_output=True, text=True)
    if proc.returncode != 0 and not proc.stdout.strip():
        raise RuntimeError(f"gh {' '.join(args[:3])} 실패: {proc.stderr.strip()[:300]}")
    return proc.stdout


def fetch_url(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 (고정된 GitHub 주소만 부른다)
        return resp.read(2_000_001)


# Semgrep 1.186.0이 기본으로 건너뛰는 폴더. 저장소 밖 임시 폴더에 test, tests, vendor, build, dist, node_modules를
# 두고 검사해 이 폴더들만 빠지는 것을 확인했다(target, examples는 검사됨). 나머지는 Semgrep 기본 무시 목록에 있는 것
SCANNER_SKIPPED_DIRS = {"test", "tests", "vendor", "build", "dist", "node_modules",
                        ".env", ".venv", ".tox", ".npm", ".yarn", ".semgrep", ".semgrep_logs"}


def scanner_skips(path: str) -> bool:
    return any(part in SCANNER_SKIPPED_DIRS for part in path.split("/")[:-1])


def blob_sha(data: bytes) -> str:
    """git이 파일 내용에 붙이는 해시. 검색 결과의 sha와 비교해 같은 파일인지 본다."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


@dataclass
class Hit:
    repo: str
    path: str
    sha: str
    query: str


@dataclass
class Repo:
    repo: str
    commit: str
    license: str
    split: str = ""  # 비어 있으면 extract 단계에서 저장소 이름으로 정한다


def search_code(query: str, pages: int, run: Runner = gh, sleep: Callable[[float], None] = time.sleep,
                log=print) -> list[Hit]:
    """코드 검색은 1분에 10번이라 요청 사이에 6.5초 쉰다."""
    hits: list[Hit] = []
    for page in range(1, pages + 1):
        out = run(["api", "-X", "GET", "search/code", "-f", f"q={query} language:java",
                   "-f", "per_page=100", "-f", f"page={page}"])
        data = json.loads(out)
        items = data.get("items", [])
        for it in items:
            hits.append(Hit(it["repository"]["full_name"], it["path"], it["sha"], query))
        log(f"  {query} {page}쪽: {len(items)}개 (전체 {data.get('total_count')})")
        if len(items) < 100:
            break
        sleep(6.5)
    return hits


def repo_info(names: list[str], run: Runner = gh, batch: int = 25, on_batch: Callable[[dict], None] | None = None,
              sleep: Callable[[float], None] = time.sleep, log=print, retries: int = 4,
              pause: float = 1.0) -> dict[str, dict]:
    """저장소별 라이선스, 포크 여부, 기본 브랜치 커밋.

    - 없는 저장소(삭제·비공개)는 빈 정보로 넣는다(라이선스가 없으므로 고르지 않음)
    - 묶음 요청이 실패하면(GitHub 일시 오류 등) 쉬었다가 다시 한다. 끝내 실패한 묶음은 넣지 않는다
      → 다음 실행 때 다시 확인된다. 한 묶음 실패로 수집 전체가 멈추지 않는다
    - on_batch: 묶음마다 결과를 넘긴다(바로 저장해서 중간에 멈춰도 확인한 부분이 남게)
    - pause: 묶음 사이에 쉬는 시간. 빠르게 많이 물으면 GitHub이 잠시 막을 수 있다
    """
    result: dict[str, dict] = {}
    for i in range(0, len(names), batch):
        part = names[i:i + batch]
        fields = []
        for k, full in enumerate(part):
            owner, name = full.split("/", 1)
            fields.append(f'r{k}: repository(owner: {json.dumps(owner)}, name: {json.dumps(name)}) '
                          "{ nameWithOwner isFork licenseInfo { spdxId } defaultBranchRef { target { oid } } }")
        data = None
        for attempt in range(retries):
            out = ""
            try:
                out = run(["api", "graphql", "-f", "query=query { " + " ".join(fields) + " }"])
                data = json.loads(out).get("data")
            except (RuntimeError, json.JSONDecodeError) as e:
                # gh의 오류 문구(RuntimeError 메시지)와 받은 응답 앞부분을 함께 남겨 원인을 알 수 있게 한다
                detail = " ".join(str(e).split())[:200]
                log(f"  저장소 정보 묶음 {i // batch + 1} 실패({attempt + 1}/{retries}): {type(e).__name__}: {detail}"
                    f" | 응답 {out[:120]!r}")
            if data is not None:
                break
            sleep(5 * (attempt + 1))
        if data is None:
            log(f"  묶음 {i // batch + 1}({part[0]} 등 {len(part)}개)은 건너뜀. 다시 돌리면 다시 확인함")
            continue
        got = {}
        for k, full in enumerate(part):
            r = data.get(f"r{k}") or {}
            ref = r.get("defaultBranchRef") or {}
            got[full] = {
                "fork": bool(r.get("isFork")),
                "license": ((r.get("licenseInfo") or {}).get("spdxId") or ""),
                "commit": ((ref.get("target") or {}).get("oid") or ""),
            }
        result.update(got)
        if on_batch:
            on_batch(got)
        sleep(pause)
        if (i // batch + 1) % 20 == 0:
            log(f"  저장소 {min(i + batch, len(names))}/{len(names)}개 확인")
    return result


def select(hits: list[Hit], info: dict[str, dict], max_files_per_repo: int) -> tuple[list[Repo], list[Hit]]:
    """허용 라이선스·포크 아님·시험 폴더 아님만 남기고, 저장소마다 파일 수를 제한한다."""
    repos: dict[str, Repo] = {}
    chosen: list[Hit] = []
    per_repo: dict[str, int] = {}
    seen: set[tuple[str, str]] = set()
    for h in hits:
        meta = info.get(h.repo)
        if not meta or meta["fork"] or meta["license"] not in ALLOWED_LICENSES or not meta["commit"]:
            continue
        if scanner_skips(h.path) or not h.path.endswith(".java") or (h.repo, h.path) in seen:
            continue
        if per_repo.get(h.repo, 0) >= max_files_per_repo:
            continue
        seen.add((h.repo, h.path))
        per_repo[h.repo] = per_repo.get(h.repo, 0) + 1
        repos.setdefault(h.repo, Repo(h.repo, meta["commit"], meta["license"]))
        chosen.append(h)
    return list(repos.values()), chosen


def raw_path(raw_dir: Path, repo: str, path: str) -> Path:
    return raw_dir / repo.replace("/", "__") / path


def download(repos: list[Repo], hits: list[Hit], raw_dir: Path, fetch: Fetcher = fetch_url, log=print,
             workers: int = 8) -> list[dict]:
    """고정한 커밋의 파일을 받는다(동시에 workers개). 이미 받은 파일은 다시 받지 않는다.
    파일 하나를 받다 실패하면 그 파일만 건너뛴다(수집 전체를 멈추지 않는다)."""
    commit_of = {r.repo: r.commit for r in repos}

    def one(h: Hit) -> dict | None:
        dest = raw_path(raw_dir, h.repo, h.path)
        if not dest.resolve().is_relative_to(raw_dir.resolve()):  # 경로에 ..이 섞인 경우
            return None
        if dest.exists():
            data = dest.read_bytes()
        else:
            # 경로의 공백·#·? 등은 인코딩한다(공백이 든 경로에서 수집 전체가 멈춘 적 있음)
            url = f"https://raw.githubusercontent.com/{h.repo}/{commit_of[h.repo]}/{quote(h.path, safe='/')}"
            try:
                data = fetch(url)
            except Exception as e:  # noqa: BLE001 (네트워크·주소 오류 모두 그 파일만 건너뜀)
                log(f"  받기 실패 {h.repo}/{h.path}: {type(e).__name__}: {e}")
                return None
            if len(data) > 2_000_000:
                return None
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        return {"repo": h.repo, "path": h.path, "query": h.query, "blob_sha": blob_sha(data),
                "same_as_indexed": (str(blob_sha(data) == h.sha).lower() if h.sha else "")}

    rows: list[dict | None] = [None] * len(hits)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(one, h): k for k, h in enumerate(hits)}
        for done, fut in enumerate(as_completed(futures), 1):
            rows[futures[fut]] = fut.result()
            if done % 200 == 0:
                log(f"  {done}/{len(hits)}개 처리")
    return [r for r in rows if r]


def write_csv(path: Path, rows: list[dict], fields: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, lineterminator="\n")
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in fields})


def read_csv(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def fixed_source_files(repo: str, commit_prefix: str, run: Runner = gh) -> tuple[str, list[str]]:
    """고정 출처(CryptoAPI-Bench)의 전체 커밋 해시와 Java 파일 목록."""
    commit = json.loads(run(["api", f"repos/{repo}/commits/{commit_prefix}"]))["sha"]
    tree = json.loads(run(["api", f"repos/{repo}/git/trees/{commit}?recursive=1"]))
    paths = [t["path"] for t in tree.get("tree", [])
             if t.get("type") == "blob" and t["path"].endswith(".java") and not scanner_skips(t["path"])]
    return commit, paths


def _load_json(path: Path, default):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default


def _save_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


def collect(datasets_dir: Path, raw_dir: Path, queries: list[str], pages: int, max_files_per_repo: int,
            run: Runner = gh, fetch: Fetcher = fetch_url, sleep=time.sleep, log=print) -> None:
    """검색 결과와 저장소 정보는 data/raw/_work/에 바로바로 저장한다. 다시 돌리면 검색을 되풀이하지 않는다
    (처음부터 다시 검색하려면 _work/search_hits.json, repo_info.json을 지운다)."""
    work = raw_dir / "_work"
    cache = _load_json(work / "search_hits.json", {})
    hits: list[Hit] = []
    for q in queries:
        key = f"{q}|{pages}"
        if key not in cache:
            cache[key] = [vars(h) for h in search_code(q, pages, run, sleep, log)]
            _save_json(work / "search_hits.json", cache)
            sleep(6.5)
        else:
            log(f"  {q}: 저장해 둔 검색 결과 {len(cache[key])}개 사용")
        hits += [Hit(**h) for h in cache[key]]
    log(f"검색 결과 {len(hits)}개, 저장소 {len({h.repo for h in hits})}개")

    info = _load_json(work / "repo_info.json", {})
    missing = sorted({h.repo for h in hits} - set(info))
    if missing:
        log(f"저장소 {len(missing)}개의 라이선스·포크 여부·커밋 확인")
        def save(got: dict) -> None:
            info.update(got)
            _save_json(work / "repo_info.json", info)
        repo_info(missing, run, on_batch=save, sleep=sleep, log=log)
        left = len(set(missing) - set(info))
        if left:
            log(f"저장소 {left}개는 확인하지 못해 이번에는 뺌(다시 돌리면 다시 확인)")
    repos, chosen = select(hits, info, max_files_per_repo)
    log(f"허용 라이선스·포크 아님·Semgrep이 건너뛰지 않는 폴더: 저장소 {len(repos)}개, 파일 {len(chosen)}개")

    for fixed in FIXED_SOURCES:
        commit, paths = fixed_source_files(fixed["repo"], fixed["commit_prefix"], run)
        lic = (repo_info([fixed["repo"]], run).get(fixed["repo"]) or {}).get("license", "")
        repos.append(Repo(fixed["repo"], commit, lic, fixed["split"]))
        chosen += [Hit(fixed["repo"], p, "", "fixed") for p in paths]
        log(f"고정 출처 {fixed['repo']}: 파일 {len(paths)}개(숨긴 시험 세트)")
    # 받기 전에 먼저 써 둔다(받다가 멈춰도 어떤 저장소·커밋을 골랐는지 남게)
    write_csv(datasets_dir / "sources.csv", [vars(r) for r in sorted(repos, key=lambda r: r.repo)],
              ["repo", "commit", "license", "split"])

    files = download(repos, chosen, raw_dir, fetch, log)
    write_csv(datasets_dir / "files.csv", sorted(files, key=lambda r: (r["repo"], r["path"])),
              ["repo", "path", "query", "blob_sha", "same_as_indexed"])
    log(f"받은 파일 {len(files)}개(실패 {len(chosen) - len(files)}개) → {datasets_dir / 'files.csv'}")


def fetch_recorded(datasets_dir: Path, raw_dir: Path, fetch: Fetcher = fetch_url, log=print) -> dict:
    """저장소에 올린 sources.csv·files.csv대로, 적힌 커밋의 파일만 다시 받는다. 검색하지 않고 CSV를 바꾸지 않는다.
    다른 사람이 같은 후보를 만들 때 쓴다(collect는 검색을 새로 해서 결과가 달라지고 CSV를 덮어쓴다).
    받은 파일의 blob 해시가 files.csv와 다르면 mismatch로 센다."""
    repos = [Repo(s["repo"], s["commit"], s["license"], s.get("split", ""))
             for s in read_csv(datasets_dir / "sources.csv")]
    known = {r.repo for r in repos}
    files = [f for f in read_csv(datasets_dir / "files.csv") if f["repo"] in known]
    if not files:
        raise RuntimeError("sources.csv·files.csv가 없거나 비어 있음")
    rows = download(repos, [Hit(f["repo"], f["path"], f["blob_sha"], f["query"]) for f in files], raw_dir, fetch, log)
    mismatch = sum(r["same_as_indexed"] != "true" for r in rows)
    result = {"files": len(files), "fetched": len(rows), "missing": len(files) - len(rows), "mismatch": mismatch}
    log(f"받은 파일 {len(rows)}/{len(files)}개, 못 받음 {result['missing']}개, 내용이 다름 {mismatch}개")
    return result


if __name__ == "__main__":  # pragma: no cover
    sys.exit("tools/diagnosis/dataset.py collect 를 쓸 것")
