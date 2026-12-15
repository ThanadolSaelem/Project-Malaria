import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import portable_migrate


class PortableMigrationTests(unittest.TestCase):
    def test_scrubs_credentials_but_keeps_environment_variable_names(self):
        value = {
            "api_key": "secret-value",
            "api_key_env": "OPENAI_API_KEY",
            "nested": {"password": "do-not-export", "model": "local"},
        }
        scrubbed = portable_migrate._scrub_secrets(value)
        self.assertEqual(scrubbed["api_key"], "")
        self.assertEqual(scrubbed["api_key_env"], "OPENAI_API_KEY")
        self.assertEqual(scrubbed["nested"]["password"], "")
        self.assertEqual(scrubbed["nested"]["model"], "local")

    def test_export_contains_only_sanitized_model_studio_config(self):
        config = {"version": 1, "slots": [{"id": "local", "api_key": "do-not-export"}]}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "model-studio.json"
            state.write_text(json.dumps(config), encoding="utf-8")
            bundle = root / "portable.zip"
            with patch.object(portable_migrate, "STUDIO_FILE", state):
                portable_migrate.export_bundle(bundle)
            with zipfile.ZipFile(bundle) as archive:
                self.assertEqual(set(archive.namelist()), {"manifest.json", "model-studio.json"})
                exported = json.loads(archive.read("model-studio.json"))
        self.assertEqual(exported["slots"][0]["api_key"], "")

    def test_remaps_unique_model_filename_under_new_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            model = Path(tmp) / "models" / "vision" / "model.gguf"
            model.parent.mkdir(parents=True)
            model.write_bytes(b"gguf")
            index = portable_migrate._build_model_index(model.parent.parent)
            unresolved = []
            mapped = portable_migrate._remap_path("C:\\old\\vision\\model.gguf", index, {}, unresolved)
        self.assertEqual(mapped, str(model.resolve()))
        self.assertEqual(unresolved, [])

    def test_ambiguous_filename_is_reported_not_guessed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for folder in ("one", "two"):
                target = root / folder / "model.gguf"
                target.parent.mkdir()
                target.write_bytes(folder.encode())
            index = portable_migrate._build_model_index(root)
            unresolved = []
            mapped = portable_migrate._remap_path("/old/model.gguf", index, {}, unresolved)
        self.assertEqual(mapped, "/old/model.gguf")
        self.assertIn("Ambiguous model path", unresolved[0])

    def test_explicit_map_resolves_duplicate_filename_by_exact_old_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for folder in ("one", "two"):
                target = root / folder / "model.gguf"
                target.parent.mkdir()
                target.write_bytes(folder.encode())
            index = portable_migrate._build_model_index(root)
            destination = str((root / "two" / "model.gguf").resolve())
            unresolved = []
            mapped = portable_migrate._remap_path(
                "D:\\old\\model.gguf", index, {"D:\\old\\model.gguf": destination}, unresolved
            )
        self.assertEqual(mapped, destination)
        self.assertEqual(unresolved, [])

    def test_import_resets_foreign_profile_ids_and_discovers_binary(self):
        config = {
            "version": 1,
            "slots": [{"id": "one", "model_path": "missing/model.gguf", "binary": "/old/llama-server"}],
            "role_routing": {"planner": {"mode": "profile", "profile_id": 87, "slot_id": ""}},
        }
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "bundle.zip"
            with zipfile.ZipFile(bundle, "w") as archive:
                archive.writestr("manifest.json", json.dumps({"schema_version": 1}))
                archive.writestr("model-studio.json", json.dumps(config))
            with patch.object(portable_migrate, "STUDIO_FILE", Path(tmp) / "model-studio.json"), \
                 patch.object(portable_migrate.shutil, "which", return_value="llama-server.exe"):
                portable_migrate.import_bundle(bundle, None, {}, "http://127.0.0.1:1", False)
                restored = json.loads((Path(tmp) / "model-studio.json").read_text(encoding="utf-8"))
        self.assertEqual(restored["slots"][0]["binary"], "llama-server.exe")
        self.assertEqual(restored["role_routing"]["planner"]["mode"], "auto")
        self.assertIsNone(restored["role_routing"]["planner"]["profile_id"])


if __name__ == "__main__":
    unittest.main()
