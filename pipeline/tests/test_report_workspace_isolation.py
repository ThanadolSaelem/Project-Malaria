import sys
import tempfile
import unittest
from pathlib import Path

PIPELINE_DIR = Path(__file__).resolve().parent.parent
if str(PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(PIPELINE_DIR))

import report_studio as rs


class TestReportStudioWorkspaceIsolation(unittest.TestCase):
    def test_legacy_unscoped_paths_rejected(self):
        legacy_paths = [
            "/workspace/shared",
            "/workspace/shared/",
            "/workspace/shared/uploads",
            "/workspace/shared/uploads/messageImage_1798606720950.jpg",
            "/workspace/shared/uploaded-folder",
            "/workspace/shared/uploaded-folder/original_files",
        ]
        for p in legacy_paths:
            self.assertTrue(rs._is_legacy_unscoped_workspace_path(p), f"should flag legacy: {p}")
            self.assertFalse(rs._is_workspace_safe_for_task(p, 62, explicit=False), f"must reject for task 62: {p}")
            self.assertFalse(rs._is_workspace_safe_for_task(p, 62, explicit=True), f"must reject even explicit legacy: {p}")

    def test_cross_task_paths_strictly_blocked(self):
        self.assertTrue(
            rs._is_workspace_safe_for_task("/workspace/shared/tasks/task-62/103.29.189.74", 62)
        )
        self.assertFalse(
            rs._is_workspace_safe_for_task("/workspace/shared/tasks/task-17/aeon-thailand-archive", 62)
        )
        self.assertFalse(
            rs._is_workspace_safe_for_task("/workspace/shared/tasks/task-62/103.29.189.74", 63)
        )
        self.assertFalse(
            rs._is_workspace_safe_for_task("/workspace/shared/chats/conv-424", 62, explicit=False)
        )

    def test_discover_task_isolated_workspace(self):
        orig_dir = rs.WORKSPACE_HOST_DIR
        try:
            with tempfile.TemporaryDirectory() as tmp:
                rs.WORKSPACE_HOST_DIR = Path(tmp)
                (Path(tmp) / "shared" / "tasks" / "task-62" / "103.29.189.74").mkdir(parents=True)
                (Path(tmp) / "shared" / "tasks" / "task-17" / "aeon-thailand-archive").mkdir(parents=True)
                self.assertEqual(
                    rs._discover_task_isolated_workspace(62),
                    "/workspace/shared/tasks/task-62/103.29.189.74",
                )
                self.assertEqual(
                    rs._discover_task_isolated_workspace(17),
                    "/workspace/shared/tasks/task-17/aeon-thailand-archive",
                )
                self.assertEqual(rs._discover_task_isolated_workspace(999), "")
        finally:
            rs.WORKSPACE_HOST_DIR = orig_dir

    def test_detect_assessment_mode_honors_mission_brief_framing(self):
        brief_md = (
            "[CASE ASSESSMENT BRIEF]\n"
            "- Mission Nature: incident_compromise_triage\n"
            "- Core Question / Objective: ตรวจว่า 103.29.189.74 ถูกบุกรุกหรือไม่\n"
            "- Report Framing: incident_triage\n"
        )
        res = rs._detect_assessment_mode(
            briefing_md=brief_md,
            task_title="Assessment: 103.29.189.74",
            task_target="103.29.189.74",
            goals=[],
            assets=[],
            findings=[{"vulnclass": "security-misconfiguration", "name": "Missing Defensive HTTP Security Headers", "summary": "missing headers"}],
            facts=[],
            workspace_files=[],
        )
        self.assertEqual(res["assessment_mode"], "incident_triage")
        self.assertEqual(res["assessment_mode_source"], "mission_brief")


if __name__ == "__main__":
    unittest.main()
