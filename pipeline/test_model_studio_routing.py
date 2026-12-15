import unittest
from unittest.mock import patch

import model_studio


def make_slot(slot_id: str, port: int, parallel_slots: int = 1) -> dict:
    return {
        "id": slot_id,
        "label": slot_id,
        "port": port,
        "alias": slot_id,
        "aliases": [slot_id],
        "model_path": f"/models/{slot_id}.gguf",
        "parallel_slots": parallel_slots,
        "ctx_size": 196608,
        "kv_cache_type": "q8_0",
        "live": {
            "status": "running",
            "running_cmd": f"llama-server --parallel {parallel_slots}",
            "model_meta": {"architecture": "test", "block_count": 32},
        },
    }


def local_role(slot_id: str, pinned_slot=None) -> dict:
    return {"mode": "local", "slot_id": slot_id, "profile_id": None, "pinned_slot": pinned_slot}


class RoleRoutingAnalysisTests(unittest.TestCase):
    def analyze(self, role_routing: dict, slots: list[dict]) -> dict:
        with patch.object(model_studio, "load_studio_config", return_value={"slots": slots, "role_routing": role_routing}):
            return model_studio.analyze_role_routing(
                role_routing=role_routing,
                slots=slots,
                profiles=[],
                agents=[],
            )

    def test_roles_on_same_port_share_server_and_get_deterministic_slots(self):
        slots = [make_slot("planner-model", 8090, 2), make_slot("worker-alias", 8090, 2), make_slot("chat-model", 8092)]
        routing = {
            "planner": local_role("planner-model"),
            "worker": local_role("worker-alias"),
            "mainagent": local_role("chat-model"),
        }

        result = self.analyze(routing, slots)

        roles = {role["role"]: role for role in result["roles"]}
        self.assertEqual(roles["planner"]["assigned_slot_id"], 0)
        self.assertEqual(roles["worker"]["assigned_slot_id"], 1)
        self.assertEqual(roles["planner"]["port"], roles["worker"]["port"])
        self.assertTrue(roles["planner"]["is_shared"])
        shared_server = next(server for server in result["servers"] if server["port"] == 8090)
        self.assertEqual(shared_server["required_slots"], 2)
        self.assertEqual(shared_server["duplicate_slot_ids"], ["planner-model", "worker-alias"])
        self.assertEqual(result["status"], "ok_shared")

    def test_different_ports_are_isolated_and_each_use_slot_zero(self):
        slots = [make_slot("planner-model", 8090), make_slot("worker-model", 8091), make_slot("chat-model", 8092)]
        routing = {
            "planner": local_role("planner-model"),
            "worker": local_role("worker-model"),
            "mainagent": local_role("chat-model"),
        }

        result = self.analyze(routing, slots)

        self.assertEqual(len(result["servers"]), 3)
        self.assertTrue(all(server["required_slots"] == 1 for server in result["servers"]))
        self.assertTrue(all(role["assigned_slot_id"] == 0 for role in result["roles"]))
        self.assertTrue(all(not role["is_shared"] for role in result["roles"]))
        self.assertEqual(result["status"], "ok_separate")

    def test_legacy_slot_pins_are_ignored_and_assignment_is_stable(self):
        slots = [make_slot("shared", 8090, 3)]
        routing = {
            "planner": local_role("shared", pinned_slot=87),
            "worker": local_role("shared", pinned_slot=0),
            "mainagent": local_role("shared", pinned_slot=42),
        }

        result = self.analyze(routing, slots)

        by_role = {role["role"]: role for role in result["roles"]}
        self.assertEqual(
            [by_role[key]["assigned_slot_id"] for key in ("planner", "worker", "mainagent")],
            [0, 1, 2],
        )
        self.assertTrue(all(by_role[key]["requested_pinned_slot"] is None for key in by_role))
        self.assertEqual(result["servers"][0]["required_slots"], 3)
        self.assertTrue(result["ready"])

    def test_cloud_profile_with_local_alias_name_is_not_misclassified(self):
        slot = make_slot("orchestrator", 8090)
        profile = {"id": 12, "model": "orchestrator", "base_url": "https://api.example.test/v1"}

        self.assertIsNone(model_studio._match_profile_to_slot(profile, [slot]))

    def test_created_local_profile_is_reused_and_uses_per_slot_context(self):
        profiles = []
        slot = make_slot("shared", 8090, 2)
        with patch.object(model_studio, "_artex_json", return_value={"id": 23}) as api:
            first = model_studio._ensure_artex_profile_for_slot(slot, profiles, 65536)
            second = model_studio._ensure_artex_profile_for_slot(slot, profiles, 65536)

        self.assertEqual(first, 23)
        self.assertEqual(second, 23)
        self.assertEqual(api.call_count, 1)
        self.assertEqual(profiles[0]["context_window_k"], 64)

    def test_quickscan_single_model_does_not_bump_deep_scan_slots(self):
        slots = [make_slot("darkfrost", 8094, 3), make_slot("glm-small", 8090, 1)]
        routing = {
            "planner": local_role("darkfrost"),
            "worker": local_role("darkfrost"),
            "mainagent": local_role("darkfrost"),
            "quickscan": local_role("glm-small"),
        }
        result = self.analyze(routing, slots)
        by_role = {r["role"]: r for r in result["roles"]}
        by_port = {s["port"]: s for s in result["servers"]}
        self.assertEqual(by_role["quickscan"]["port"], 8090)
        self.assertEqual(by_role["quickscan"]["assigned_slot_id"], 0)
        self.assertEqual(by_port[8094]["required_slots"], 3)
        self.assertEqual(by_port[8090]["required_slots"], 1)

        # Even if quickscan temporarily shares darkfrost, it pauses Deep Scan so required_slots stays 3 (not 4)
        routing["quickscan"] = local_role("darkfrost")
        shared = self.analyze(routing, slots)
        shared_by_port = {s["port"]: s for s in shared["servers"]}
        self.assertEqual(shared_by_port[8094]["required_slots"], 3)


class WindowsProcessParsingTests(unittest.TestCase):
    def test_netstat_parser_returns_only_listeners_on_requested_port(self):
        output = """\
  TCP    0.0.0.0:8090           0.0.0.0:0              LISTENING       1234
  TCP    [::]:8090              [::]:0                 LISTENING       1234
  TCP    127.0.0.1:8091         0.0.0.0:0              LISTENING       5678
  TCP    127.0.0.1:8090         127.0.0.1:50000        ESTABLISHED     1111
"""
        self.assertEqual(model_studio._parse_windows_netstat_listeners(output, 8090), [1234])


if __name__ == "__main__":
    unittest.main()
