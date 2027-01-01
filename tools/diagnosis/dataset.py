#!/usr/bin/env python3
"""진단 데이터셋 만들기: 수집 → 후보 뽑기 → 라벨 → 교차 확인 → 최종 라벨.
사용법은 tools/diagnosis/datasets/README.md "라벨링 도구" 절 참고.

    python3 tools/diagnosis/dataset.py collect            # GitHub에서 파일 받기(약 15분, gh 로그인 필요)
    python3 tools/diagnosis/dataset.py fetch              # 올린 CSV대로 같은 파일 다시 받기(다른 사람이 같은 후보를 만들 때)
    python3 tools/diagnosis/dataset.py extract            # 후보 뽑기, 학습·시험 나누기
    python3 tools/diagnosis/dataset.py label --labeler B  # 라벨 화면(http://127.0.0.1:8765)
    python3 tools/diagnosis/dataset.py agree B claude --split test   # 일치율(시험 세트에서)
    python3 tools/diagnosis/dataset.py review claude      # 검수 표본 뽑기
    python3 tools/diagnosis/dataset.py finalize --train claude --test B C   # datasets/labels.csv 만들기
"""

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATASETS = HERE / "datasets"
RAW = HERE / "data" / "raw"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="dataset.py", description="진단 데이터셋 수집·라벨링")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect", help="GitHub에서 후보 파일 받기")
    c.add_argument("--pages", type=int, default=10, help="검색어마다 받을 쪽 수(1쪽 100개, 최대 10)")
    c.add_argument("--max-files-per-repo", type=int, default=10)
    c.add_argument("--query", action="append", help="검색어(여러 번). 없으면 기본 검색어")
    sub.add_parser("fetch", help="올린 sources.csv·files.csv대로 같은 커밋의 파일 다시 받기(검색 안 함, CSV 안 바꿈)")
    e = sub.add_parser("extract", help="후보 뽑기")
    e.add_argument("--no-rules", action="store_true", help="Semgrep 없이(라벨 화면에 규칙 참고를 붙이지 않음)")
    l = sub.add_parser("label", help="라벨 화면")
    l.add_argument("--labeler", required=True, help="라벨하는 사람(영문, 예: A, B)")
    l.add_argument("--port", type=int, default=8765)
    a = sub.add_parser("agree", help="두 사람 라벨 비교")
    a.add_argument("a")
    a.add_argument("b")
    a.add_argument("--split", choices=("train", "test"), help="한쪽 세트만 비교")
    r = sub.add_parser("review", help="검수 표본 뽑기(아직 검수 묶음에 들지 않은 라벨 전체가 다음 묶음)")
    r.add_argument("labeler")
    f = sub.add_parser("finalize", help="최종 라벨 파일 만들기")
    f.add_argument("--train", nargs="+", required=True, help="학습 세트 라벨 담당")
    f.add_argument("--test", nargs="+", required=True, help="시험 세트 라벨 담당")
    args = p.parse_args(argv)

    if args.cmd == "collect":
        from labeling.collect import DEFAULT_QUERIES, collect
        collect(DATASETS, RAW, args.query or DEFAULT_QUERIES, min(args.pages, 10), args.max_files_per_repo)
    elif args.cmd == "fetch":
        from labeling.collect import fetch_recorded
        result = fetch_recorded(DATASETS, RAW)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 1 if result["missing"] or result["mismatch"] else 0
    elif args.cmd == "extract":
        from labeling.extract import extract, scanner_findings
        findings = None if args.no_rules else scanner_findings(RAW)
        extract(DATASETS, RAW, findings)
    elif args.cmd == "label":
        from labeling.server import serve
        from labeling.store import Store
        serve(Store(DATASETS, RAW, args.labeler), args.port)
    elif args.cmd == "agree":
        from labeling.agreement import agree
        print(json.dumps(agree(DATASETS, args.a, args.b, args.split), ensure_ascii=False, indent=2))
    elif args.cmd == "review":
        from labeling.review import new_batch
        print(json.dumps(new_batch(DATASETS, RAW, args.labeler), ensure_ascii=False, indent=2))
    elif args.cmd == "finalize":
        from labeling.agreement import finalize
        print(json.dumps(finalize(DATASETS, args.train, args.test), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
