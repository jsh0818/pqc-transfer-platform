"""학습 세트 AI 라벨의 검수 표본 뽑기(README 1절 "라벨 담당").

아직 검수 묶음에 들지 않은 학습 세트 라벨 전체를 다음 묶음으로 삼고, 그중
- REVIEW, EXCLUDE로 라벨한 것과 규칙 결과와 다른 것은 모두
- 나머지(라벨과 규칙이 같은 것)에서는 RANDOM_SHARE만큼 무작위로(라벨과 규칙이 같이 틀린 경우를 잡으려고)
사람이 검수한다. 무작위 표본은 라벨한 사람과 묶음 번호로 시드를 정해 언제 돌려도 같다.

결과
- datasets/labels/review-<labeler>.csv: 묶음에 든 라벨 전체(id, batch, pick, result, note). 검수 결과를 result에 적는다
  (agree 또는 changed). 고친 라벨은 labels/resolved.csv에 적는다
- data/raw/_work/review-<labeler>-<batch>.md: 검수할 항목의 라벨·이유·코드(올리지 않음)
"""

from __future__ import annotations

import random
from pathlib import Path

from labeling.collect import read_csv, write_csv
from labeling.store import SAFE_REASONS, Store, labels_path

RANDOM_SHARE = 0.15  # 200개당 30개
REVIEW_FIELDS = ["id", "batch", "pick", "result", "note"]
PICK_ORDER = ("EXCLUDE", "REVIEW", "rule", "random")
PICK_TITLE = {"EXCLUDE": "EXCLUDE로 뺀 것", "REVIEW": "REVIEW(판단 불가)로 둔 것",
              "rule": "규칙 결과와 다르게 라벨한 것", "random": "라벨과 규칙이 같은 것 중 무작위"}
CONTEXT = 12  # 노란 줄 앞뒤로 보여 줄 줄 수


def review_path(datasets_dir: Path, labeler: str) -> Path:
    return labels_path(datasets_dir, labeler).with_name(f"review-{labeler}.csv")  # labels_path가 이름을 확인한다


def differs_from_rule(label: str, hint: str | None) -> bool:
    """규칙 결과(VULNERABLE, REVIEW, SUPPRESSED, NONE)와 라벨이 다른가. NONE·SUPPRESSED는 SAFE 쪽으로 본다."""
    if hint is None:
        return False  # 규칙 결과 없이 뽑았음(--no-rules)
    expected = hint if hint in ("VULNERABLE", "REVIEW") else "SAFE"
    return (label if label in ("VULNERABLE", "REVIEW") else "SAFE") != expected


def new_batch(datasets_dir: Path, raw_dir: Path, labeler: str) -> dict:
    store = Store(datasets_dir, raw_dir, labeler)
    path = review_path(datasets_dir, labeler)
    log = read_csv(path)
    done = {r["id"] for r in log}
    ids = [i for i in store.order if i in store.labels and i not in done and store.by_id[i]["split"] == "train"]
    if not ids:
        return {"batch": None, "labels": 0}
    batch = max((int(r["batch"]) for r in log), default=0) + 1
    pick: dict[str, str] = {}
    for i in ids:
        label = store.labels[i]["label"]
        if label in ("EXCLUDE", "REVIEW"):
            pick[i] = label
        elif differs_from_rule(label, store.rules.get(i)):
            pick[i] = "rule"
    rest = sorted(i for i in ids if i not in pick)
    k = min(len(rest), max(1, round(len(ids) * RANDOM_SHARE)))
    for i in random.Random(f"{labeler}-{batch}").sample(rest, k):
        pick[i] = "random"
    rows = log + [{"id": i, "batch": batch, "pick": pick.get(i, ""), "result": "", "note": ""} for i in ids]
    write_csv(path, rows, REVIEW_FIELDS)
    md = raw_dir / "_work" / f"review-{labeler}-{batch}.md"
    md.parent.mkdir(parents=True, exist_ok=True)
    md.write_text(render(store, batch, ids, pick), encoding="utf-8")
    counts = {p: sum(v == p for v in pick.values()) for p in PICK_ORDER}
    return {"batch": batch, "labels": len(ids), "picked": len(pick), "by_pick": counts, "file": str(md)}


def render(store: Store, batch: int, ids: list[str], pick: dict[str, str]) -> str:
    out = [f"# {store.labeler} 라벨 검수 {batch}묶음 (학습 세트 {len(ids)}개 중 {len(pick)}개)", "",
           "각 항목: 라벨, 이유, 위치(GitHub 링크), 노란 줄 앞뒤 코드. `>>` 표시가 판단 대상 줄이다.",
           "기준은 tools/diagnosis/datasets/README.md 1-1절. 번호마다 동의 또는 맞는 라벨과 이유를 알려 주면 된다.", ""]
    n = 0
    for p in PICK_ORDER:
        group = [i for i in ids if pick.get(i) == p]
        if not group:
            continue
        out += [f"## {PICK_TITLE[p]} ({len(group)}개)", ""]
        for i in group:
            n += 1
            it, lab = store.item(i), store.labels[i]
            reason = f" ({SAFE_REASONS[lab['safe_reason']]})" if lab.get("safe_reason") in SAFE_REASONS else ""
            out += [f"### {n}. **{lab['label']}**{reason} — {lab['note'] or '(이유 없음)'}", "",
                    f"[{it['repo']} / {it['path']}:{it['line']}]({it['url']}) · 종류 {it['kind']} `{it['api']}`"
                    f" · 규칙 참고 {it['rule'] or '결과 없음'}", "", "```java"]
            lines = it["code"].split("\n")
            hit = int(it["line"]) - it["start_line"]
            for k in range(max(0, hit - CONTEXT), min(len(lines), hit + CONTEXT + 1)):
                out.append(f"{'>>' if k == hit else '  '}{it['start_line'] + k:6d} {lines[k]}")
            out += ["```", ""]
    return "\n".join(out)
