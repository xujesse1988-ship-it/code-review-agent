"""评测打分器单元测试：全局一对一分配、acceptable 中性裁决、干净 PR 永不豁免。"""

from __future__ import annotations

import asyncio
import unittest

from code_review_agent.eval.runner import _score_case

BUG_CASE = {
    "id": "bug_x",
    "is_clean_pr": False,
    "expected_bugs": [
        {"bug_id": "timeout", "file": "c.py", "keywords": ["timeout", "超时", "阻塞"]},
        {"bug_id": "swallow", "file": "c.py", "keywords": ["except", "吞", "静默", "logging"]},
    ],
    "acceptable_findings": [
        {"id": "recv", "file": "c.py", "keywords": ["recv", "半包"], "source": "kb"},
    ],
}


def _f(msg: str, file: str = "c.py") -> dict:
    return {"file": file, "line": 1, "category": "reliability", "message": msg}


def _score(case: dict, findings: list[dict]) -> dict:
    return asyncio.run(_score_case(case, findings, None, ""))


class TestScorer(unittest.TestCase):
    def test_global_assignment_prefers_strongest_match(self) -> None:
        # recv 告警松散命中 swallow 的“吞”，但真正的 swallow 告警命中更多关键词，应被优先分配
        findings = [
            _f("socket 未设置超时会永久阻塞"),
            _f("单次 recv 半包会被吞成 None"),
            _f("宽泛 except 静默返回 None 且无 logging"),
        ]
        s = _score(BUG_CASE, findings)
        self.assertEqual((s["tp"], s["fn"], s["fp"]), (2, 0, 1))
        self.assertEqual(s["acceptable"], 1)
        self.assertEqual(s["fp_adjudicated"], 0)
        self.assertEqual(s["acceptable_ids"], ["recv"])

    def test_unrelated_extra_finding_stays_fp(self) -> None:
        findings = [_f("未设置超时"), _f("except 静默吞异常"), _f("变量命名不规范")]
        s = _score(BUG_CASE, findings)
        self.assertEqual(s["fp"], 1)
        self.assertEqual(s["fp_adjudicated"], 1)

    def test_clean_pr_never_gets_acceptable(self) -> None:
        clean = {**BUG_CASE, "id": "clean_x", "is_clean_pr": True, "expected_bugs": []}
        s = _score(clean, [_f("单次 recv 半包")])
        self.assertEqual(s["fp"], 1)
        self.assertEqual(s["acceptable"], 0)
        self.assertEqual(s["clean_pr_fp"], 1)

    def test_compound_finding_covers_two_bugs_without_extra_fp(self) -> None:
        s = _score(BUG_CASE, [_f("未设置超时且 except 静默吞异常")])
        self.assertEqual((s["tp"], s["fn"], s["fp"]), (2, 0, 0))


if __name__ == "__main__":
    unittest.main()
