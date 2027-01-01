"""교차 확인과 최종 라벨.

- agree: 둘이 모두 라벨한 후보의 일치율, Cohen's kappa, 혼동표, 불일치 목록. split으로 학습·시험 한쪽만 볼 수 있다
- finalize: 최종 라벨 파일(datasets/labels.csv). 학습 세트는 train 담당(Claude), 시험 세트는 test 담당(사람) 라벨만 쓴다.
  담당 라벨이 하나면 그대로, 둘 이상이 다르면 resolved.csv가 있어야 들어간다. resolved.csv는 검수에서 고친 것도 적는다
  (README 1절 "라벨 담당"). Claude의 시험 세트 라벨은 일치율을 재는 데만 쓰고 최종에 넣지 않는다
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from labeling.collect import read_csv, write_csv
from labeling.store import LABELS, labels_path

FINAL_FIELDS = ["repo", "commit", "path", "line", "kind", "api", "label", "safe_reason", "split", "license", "source",
                "note"]


def kappa(pairs: list[tuple[str, str]]) -> float | None:
    """Cohen's kappa. 우연히 같을 확률을 뺀 일치도(1 완전 일치, 0 우연 수준)."""
    n = len(pairs)
    if n == 0:
        return None
    observed = sum(a == b for a, b in pairs) / n
    ca, cb = Counter(a for a, _ in pairs), Counter(b for _, b in pairs)
    expected = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
    if expected == 1:
        return 1.0
    return (observed - expected) / (1 - expected)


def agree(datasets_dir: Path, a: str, b: str, split: str | None = None) -> dict:
    la = {r["id"]: r for r in read_csv(labels_path(datasets_dir, a))}
    lb = {r["id"]: r for r in read_csv(labels_path(datasets_dir, b))}
    both = sorted(set(la) & set(lb))
    if split:
        in_split = {c["id"] for c in read_csv(datasets_dir / "candidates.csv") if c["split"] == split}
        both = [i for i in both if i in in_split]
    pairs = [(la[i]["label"], lb[i]["label"]) for i in both]
    confusion = Counter(pairs)
    # 둘 다 SAFE인 것끼리 이유 유형이 같은지(참고용. 관문은 라벨 일치율로만 본다)
    safe = [(la[i].get("safe_reason", ""), lb[i].get("safe_reason", "")) for i in both
            if la[i]["label"] == lb[i]["label"] == "SAFE"]
    disagreements = [{"id": i, a: la[i]["label"], b: lb[i]["label"], f"{a}_note": la[i]["note"],
                      f"{b}_note": lb[i]["note"]} for i in both if la[i]["label"] != lb[i]["label"]]
    # finalize는 이것도 합의(resolved.csv)가 있어야 넣으므로, 고칠 id를 라벨 불일치와 함께 보여 준다
    safe_reason_disagreements = [{"id": i, a: la[i].get("safe_reason", ""), b: lb[i].get("safe_reason", ""),
                                  f"{a}_note": la[i]["note"], f"{b}_note": lb[i]["note"]} for i in both
                                 if la[i]["label"] == lb[i]["label"] == "SAFE"
                                 and la[i].get("safe_reason", "") != lb[i].get("safe_reason", "")]
    return {
        "split": split or "all",
        "both": len(both),
        "agreement": (sum(x == y for x, y in pairs) / len(pairs)) if pairs else None,
        "kappa": kappa(pairs),
        "safe_reason_agreement": (sum(x == y for x, y in safe) / len(safe)) if safe else None,
        "confusion": {f"{x}/{y}": n for (x, y), n in sorted(confusion.items())},
        "disagreements": disagreements,
        "safe_reason_disagreements": safe_reason_disagreements,
    }


def finalize(datasets_dir: Path, train: list[str], test: list[str]) -> dict:
    """train·test: 각 세트의 라벨 담당. 담당이 아닌 사람의 라벨은 그 세트에서 쓰지 않는다."""
    if not train or not test:
        raise ValueError("학습·시험 세트의 라벨 담당을 모두 적어야 함")
    candidates = {c["id"]: c for c in read_csv(datasets_dir / "candidates.csv")}
    per = {name: {r["id"]: r for r in read_csv(labels_path(datasets_dir, name))} for name in {*train, *test}}
    resolved = {r["id"]: r for r in read_csv(datasets_dir / "labels" / "resolved.csv")}
    rows, pending = [], []
    for cid, c in candidates.items():
        owners = train if c["split"] == "train" else test
        voters = [n for n in owners if cid in per[n]]
        if cid in resolved:
            r = resolved[cid]
            label, reason, source, note = r["label"], r.get("safe_reason", ""), "resolved", r.get("note", "")
        elif not voters:
            continue
        elif len({(per[n][cid]["label"], per[n][cid].get("safe_reason", "")) for n in voters}) > 1:
            pending.append(cid)  # 라벨이나 SAFE 이유가 다르면 합의(resolved.csv)가 있어야 들어간다
            continue
        else:
            first = per[voters[0]][cid]
            label, reason, source = first["label"], first.get("safe_reason", ""), "+".join(sorted(voters))
            note = " / ".join(per[n][cid]["note"] for n in sorted(voters) if per[n][cid]["note"])
        if label not in LABELS:
            raise ValueError(f"{cid}: 알 수 없는 라벨 {label}")
        if (label == "SAFE") != bool(reason):
            raise ValueError(f"{cid}: SAFE에는 이유 유형이 있어야 하고 다른 라벨에는 없어야 함")
        if label == "EXCLUDE":
            continue
        rows.append({**{k: c[k] for k in ("repo", "commit", "path", "line", "kind", "api", "split", "license")},
                     "label": label, "safe_reason": reason, "source": source, "note": note})
    rows.sort(key=lambda r: (r["split"], r["repo"], r["path"], int(r["line"]), r["kind"], r["api"]))
    write_csv(datasets_dir / "labels.csv", rows, FINAL_FIELDS)
    counts = Counter((r["split"], r["label"]) for r in rows)
    return {"rows": len(rows), "pending": len(pending), "counts": {f"{s}/{l}": n for (s, l), n in sorted(counts.items())}}
