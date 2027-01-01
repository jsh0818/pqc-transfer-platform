"""후보, 코드, 라벨 파일 읽고 쓰기. 라벨 화면과 교차 확인이 같이 쓴다."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import tempfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from labeling.collect import read_csv

LABELS = ("VULNERABLE", "SAFE", "REVIEW", "EXCLUDE")
# SAFE의 이유 유형(README 1-1절). SAFE일 때만 쓰고 반드시 하나를 고른다
SAFE_REASONS = {
    "algorithm": "안전 알고리즘",  # 3단계(해시·MAC·대칭키 API)와 5단계(AES 등)
    "value": "값만 정함",  # 2단계: 상수 정의·대입·return·배열·맵
    "comment": "주석",  # 2단계: 주석 속 코드
    "not_crypto": "암호 기능 아님",  # 2단계: 비교·출력·로그·예외 메시지·case 이름
}
LABEL_FIELDS = ["id", "label", "safe_reason", "note", "labeler", "labeled_at"]
PER_REPO = 3  # 라벨 순서에서 한 바퀴에 한 저장소가 차지할 수 있는 수


def labels_path(datasets_dir: Path, labeler: str) -> Path:
    if not labeler.replace("-", "").replace("_", "").isalnum():
        raise ValueError("labeler는 영문·숫자·-·_만")
    return datasets_dir / "labels" / f"{labeler}.csv"


class Store:
    def __init__(self, datasets_dir: Path, raw_dir: Path, labeler: str):
        self.datasets_dir = datasets_dir
        self.labeler = labeler
        self.path = labels_path(datasets_dir, labeler)
        self.candidates = read_csv(datasets_dir / "candidates.csv")
        self.by_id = {c["id"]: c for c in self.candidates}
        self.snippets: dict[str, dict] = {}
        snip = raw_dir / "_work" / "snippets.jsonl"
        if snip.exists():
            for line in snip.read_text(encoding="utf-8").splitlines():
                d = json.loads(line)
                self.snippets[d["id"]] = d
        rules = raw_dir / "_work" / "rules.json"
        self.rules: dict[str, str] = json.loads(rules.read_text(encoding="utf-8")) if rules.exists() else {}
        self.labels: dict[str, dict] = {r["id"]: r for r in read_csv(self.path)}
        self.order = queue_order(self.candidates)

    def item(self, cid: str) -> dict | None:
        c = self.by_id.get(cid)
        if not c:
            return None
        snip = self.snippets.get(cid, {})
        blind = c["blind"] == "true"
        return {
            **{k: c[k] for k in ("id", "repo", "commit", "path", "line", "kind", "api", "scope", "split", "license")},
            "blind": blind,
            "code": snip.get("text", ""),
            "start_line": int(snip.get("start_line", c["start_line"])),
            # 시험 세트는 규칙 결과를 보내지 않는다(화면에서 숨기는 게 아니라 아예 넘기지 않음)
            "rule": None if blind else self.rules.get(cid),
            "label": self.labels.get(cid),
            "url": f"https://github.com/{c['repo']}/blob/{c['commit']}/{c['path']}#L{c['start_line']}-L{c['end_line']}",
        }

    def next_id(self, split: str, after: str | None = None) -> str | None:
        """아직 라벨하지 않은 다음 후보. split: train | test | all."""
        ids = [i for i in self.order if split == "all" or self.by_id[i]["split"] == split]
        start = ids.index(after) + 1 if after in ids else 0
        for i in ids[start:] + ids[:start]:
            if i not in self.labels:
                return i
        return None

    def previous_id(self, split: str, before: str) -> str | None:
        ids = [i for i in self.order if split == "all" or self.by_id[i]["split"] == split]
        if before not in ids:
            return None
        k = ids.index(before)
        return ids[k - 1] if k > 0 else None

    def save(self, cid: str, label: str, note: str, safe_reason: str = "") -> dict:
        if cid not in self.by_id:
            raise KeyError(cid)
        if label not in LABELS:
            raise ValueError(f"라벨은 {', '.join(LABELS)} 중 하나")
        if label == "SAFE" and safe_reason not in SAFE_REASONS:
            raise ValueError(f"SAFE는 이유 유형이 필요함({', '.join(SAFE_REASONS)})")
        if label != "SAFE" and safe_reason:
            raise ValueError("이유 유형은 SAFE에만 붙임")
        note = " ".join(note.split())[:500]
        if label == "EXCLUDE" and not note:
            raise ValueError("EXCLUDE는 이유(note)가 필요함")
        row = {"id": cid, "label": label, "safe_reason": safe_reason, "note": note, "labeler": self.labeler,
               "labeled_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
        self.labels[cid] = row
        self._write()
        return row

    def _write(self) -> None:
        """임시 파일에 쓰고 바꿔 끼운다(쓰는 도중 꺼져도 라벨 파일이 깨지지 않게)."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        rows = [self.labels[i] for i in sorted(self.labels, key=lambda i: self.order_index.get(i, 1 << 30))]
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, suffix=".tmp")
        with os.fdopen(fd, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=LABEL_FIELDS, lineterminator="\n")
            w.writeheader()
            for r in rows:
                w.writerow({k: r.get(k, "") for k in LABEL_FIELDS})
        os.replace(tmp, self.path)

    @property
    def order_index(self) -> dict[str, int]:
        return {i: k for k, i in enumerate(self.order)}

    def stats(self) -> dict:
        out: dict[str, dict] = {}
        for split in ("train", "test"):
            ids = [c["id"] for c in self.candidates if c["split"] == split]
            counts = defaultdict(int)
            for i in ids:
                if i in self.labels:
                    counts[self.labels[i]["label"]] += 1
            out[split] = {"total": len(ids), "labeled": sum(counts.values()), "by_label": dict(counts)}
        return out


def queue_order(candidates: list[dict], per_repo: int = PER_REPO) -> list[str]:
    """라벨 순서. 종류·API·인자 형태별로 묶어 돌아가며 꺼낸다(앞쪽 몇백 개만 라벨해도 여러 경우가 섞이게).
    묶음 안의 순서는 id 해시로 섞는다. 한 저장소는 모든 저장소가 per_repo개씩 나온 뒤에야 다음 per_repo개가 나온다
    (후보가 많은 저장소 하나가 앞쪽을 차지하지 않게). 언제 돌려도 같은 순서다."""
    groups: dict[str, list[str]] = defaultdict(list)
    for c in sorted(candidates, key=lambda c: hashlib.sha256(c["id"].encode()).hexdigest()):
        groups[f"{c['kind']}:{c['api']}:{c.get('arg', '')}"].append(c["id"])
    order: list[str] = []
    queues = [groups[k] for k in sorted(groups)]
    while any(queues):
        for q in queues:
            if q:
                order.append(q.pop(0))
    repo = {c["id"]: c.get("repo", "") for c in candidates}
    seen: dict[str, int] = defaultdict(int)
    rounds = {}
    for i in order:
        rounds[i] = seen[repo[i]] // per_repo
        seen[repo[i]] += 1
    return sorted(order, key=lambda i: rounds[i])  # 정렬은 안정적이라 같은 바퀴 안에서는 위 순서를 지킨다
