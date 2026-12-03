"""留出集锁文件（holdout.lock）校验的单元测试。"""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from code_review_agent.eval.runner import _verify_dataset_lock


class TestDatasetLock(unittest.TestCase):
    def test_lock_pass_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ds = Path(tmp) / "holdout.json"
            ds.write_text("[]", encoding="utf-8")
            Path(tmp, "holdout.lock").write_text(
                json.dumps({"sha256": hashlib.sha256(b"[]").hexdigest(), "locked_at": "t"}), encoding="utf-8"
            )
            self.assertIsNotNone(_verify_dataset_lock(ds))
            ds.write_text("[ ]", encoding="utf-8")
            with self.assertRaises(SystemExit):
                _verify_dataset_lock(ds)
            self.assertIsNone(_verify_dataset_lock(ds, allow_unlocked=True))

    def test_no_lock_file_is_noop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ds = Path(tmp) / "dataset.json"
            ds.write_text("[]", encoding="utf-8")
            self.assertIsNone(_verify_dataset_lock(ds))

    def test_real_holdout_lock_still_matches(self) -> None:
        holdout = Path(__file__).resolve().parents[1] / "eval" / "holdout.json"
        if holdout.exists():
            self.assertIsNotNone(_verify_dataset_lock(holdout))


if __name__ == "__main__":
    unittest.main()
