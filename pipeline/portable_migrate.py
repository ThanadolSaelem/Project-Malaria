#!/usr/bin/env python3
"""Export/import the machine-specific Model Studio setup for a fresh checkout.

The bundle intentionally excludes credentials, databases, case data and model weights.
Only Python's standard library is required.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import shutil
import sys
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

PIPELINE_DIR = Path(__file__).resolve().parent
STUDIO_FILE = PIPELINE_DIR / "model-studio.json"
NODE_CONFIG_FILE = PIPELINE_DIR / "node-config.json"
BUNDLE_SCHEMA = 1
PATH_KEYS = {"model_path", "mmproj_path", "draft_model_path", "lora_path"}
SECRET_KEYS = {
    "api_key", "apikey", "default_api_key", "access_token", "refresh_token",
    "token", "password", "secret", "authorization", "client_secret",
}


def _is_secret_key(key: str) -> bool:
    normalized = key.casefold().replace("-", "_")
    if normalized.endswith("_env"):
        return False
    compact = normalized.replace("_", "")
    return normalized in SECRET_KEYS or compact in {"clientsecret", "apikey", "accesstoken", "refreshtoken"} or normalized.endswith(("_secret", "_token", "_password", "_api_key"))


def _scrub_secrets(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: ("" if _is_secret_key(str(key)) else _scrub_secrets(item))
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_scrub_secrets(item) for item in value]
    return value


def _read_studio_config() -> dict[str, Any]:
    if not STUDIO_FILE.is_file():
        raise FileNotFoundError(
            f"{STUDIO_FILE} does not exist. Start Model Studio and save its settings first."
        )
    value = json.loads(STUDIO_FILE.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or not isinstance(value.get("slots"), list):
        raise ValueError("Model Studio config has an invalid format (expected a slots array).")
    return value


def export_bundle(output: Path) -> None:
    config = _scrub_secrets(_read_studio_config())
    manifest = {
        "schema_version": BUNDLE_SCHEMA,
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "source_platform": platform.platform(),
        "contents": ["model-studio.json"],
        "excluded": ["API keys/secrets", "ARTEX database", "case data", "GGUF/model files", "logs"],
    }
    output = output.expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2))
        archive.writestr("model-studio.json", json.dumps(config, ensure_ascii=False, indent=2))
    print(f"Exported portable Model Studio config: {output}")
    print("No credentials, ARTEX database, task/case data, model weights or logs were included.")


def _read_bundle(bundle: Path) -> dict[str, Any]:
    with zipfile.ZipFile(bundle, "r") as archive:
        names = set(archive.namelist())
        if not {"manifest.json", "model-studio.json"}.issubset(names):
            raise ValueError("Bundle must contain manifest.json and model-studio.json.")
        manifest = json.loads(archive.read("manifest.json"))
        if manifest.get("schema_version") != BUNDLE_SCHEMA:
            raise ValueError(f"Unsupported bundle schema: {manifest.get('schema_version')!r}")
        config = json.loads(archive.read("model-studio.json"))
    if not isinstance(config, dict) or not isinstance(config.get("slots"), list):
        raise ValueError("Bundle contains an invalid Model Studio config.")
    return config


def _build_model_index(root: Path) -> dict[str, list[Path]]:
    index: dict[str, list[Path]] = {}
    excluded = {".git", "node_modules", "__pycache__", "target", "dist"}
    for base, dirs, files in os.walk(root):
        dirs[:] = [name for name in dirs if name not in excluded]
        for name in files:
            path = Path(base) / name
            index.setdefault(name.casefold(), []).append(path)
    return index


def _remap_path(
    raw: str,
    model_index: dict[str, list[Path]],
    explicit_maps: dict[str, str],
    unresolved: list[str],
) -> str:
    source = str(raw or "").strip()
    if not source:
        return source
    if source in explicit_maps:
        return explicit_maps[source]
    if Path(source).exists():
        return str(Path(source).resolve())
    portable_name = Path(source.replace("\\", "/")).name
    matches = model_index.get(portable_name.casefold(), [])
    if len(matches) == 1:
        return str(matches[0].resolve())
    if len(matches) > 1:
        unresolved.append(f"Ambiguous model path {source!r}: {len(matches)} files share its name; add --map.")
    else:
        unresolved.append(f"Model path not found: {source!r}; select it in Model Studio or add --map.")
    return source


def _rewrite_paths(
    value: Any,
    model_index: dict[str, list[Path]],
    explicit_maps: dict[str, str],
    unresolved: list[str],
) -> None:
    if isinstance(value, dict):
        for key, item in list(value.items()):
            if key in PATH_KEYS and isinstance(item, str):
                value[key] = _remap_path(item, model_index, explicit_maps, unresolved)
            else:
                _rewrite_paths(item, model_index, explicit_maps, unresolved)
    elif isinstance(value, list):
        for item in value:
            _rewrite_paths(item, model_index, explicit_maps, unresolved)


def _backup_then_write(path: Path, content: str) -> Path | None:
    backup = None
    if path.exists():
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        backup = path.with_name(f"{path.name}.backup-{stamp}")
        shutil.copy2(path, backup)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(content, encoding="utf-8")
    os.replace(temp, path)
    return backup


def _sync_to_control_plane(base_url: str) -> str:
    config = _read_studio_config()
    body = json.dumps({
        "role_routing": config.get("role_routing", {}),
        "auto_scale_slots": True,
        "auto_restart": False,
    }).encode("utf-8")
    request = urllib.request.Request(
        f"{base_url.rstrip('/')}/api/model-studio/routing/save",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            result = json.loads(response.read().decode("utf-8"))
        if not result.get("ok", True):
            return f"Control-plane sync returned an error: {result}"
        return "Role routing synced to Model Studio/ARTEX."
    except (OSError, urllib.error.URLError, ValueError) as exc:
        return f"Control plane not reachable ({exc}); start the stack, then run this command again with 'sync'."


def import_bundle(
    bundle: Path,
    model_dir: Path | None,
    explicit_maps: dict[str, str],
    control_plane: str,
    sync: bool,
) -> None:
    config = _read_bundle(bundle.expanduser().resolve())
    unresolved: list[str] = []
    if model_dir and not model_dir.expanduser().is_dir():
        raise ValueError(f"--models-dir is not an existing directory: {model_dir}")
    model_index = _build_model_index(model_dir.expanduser().resolve()) if model_dir else {}
    _rewrite_paths(config, model_index, explicit_maps, unresolved)

    # Executable paths are machine/OS-specific; rediscover llama-server on this host.
    binary = shutil.which("llama-server") or shutil.which("llama-server.exe") or ""
    if not binary:
        binary = next((
            str(Path(slot.get("binary") or "").expanduser())
            for slot in config["slots"]
            if isinstance(slot, dict)
            and Path(str(slot.get("binary") or "")).expanduser().is_file()
        ), "")
    for slot in config["slots"]:
        if isinstance(slot, dict):
            slot["binary"] = binary
    if model_dir:
        config["extra_scan_dirs"] = [str(model_dir.expanduser().resolve())]
    else:
        config["extra_scan_dirs"] = []

    # Profile IDs belong to one ARTEX database. Do not accidentally bind a role to
    # an unrelated profile with the same numeric ID in a fresh database.
    reset_profiles: list[str] = []
    routing = config.get("role_routing")
    if isinstance(routing, dict):
        for role, item in routing.items():
            if isinstance(item, dict) and item.get("mode") == "profile" and item.get("profile_id") is not None:
                item.update({"mode": "auto", "slot_id": "", "profile_id": None})
                reset_profiles.append(str(role))

    target = STUDIO_FILE
    target.parent.mkdir(parents=True, exist_ok=True)
    backup = _backup_then_write(target, json.dumps(config, ensure_ascii=False, indent=2) + "\n")
    print(f"Imported portable config to {target}")
    if backup:
        print(f"Previous config backed up to {backup}")
    if reset_profiles:
        print("Reset profile-ID-based role choices to Auto (database IDs do not transfer): " + ", ".join(reset_profiles))
    if unresolved:
        print("Model paths needing attention:")
        for item in unresolved:
            print(f"  - {item}")
    if sync:
        print(_sync_to_control_plane(control_plane))
    else:
        print("Start Project-Malaria, then run: python pipeline/portable_migrate.py sync")


def parse_maps(items: list[str]) -> dict[str, str]:
    result = {}
    for item in items:
        if "=" not in item:
            raise ValueError(f"Invalid --map {item!r}; expected OLD_PATH=NEW_PATH")
        old, new = item.split("=", 1)
        if not old.strip() or not new.strip():
            raise ValueError(f"Invalid --map {item!r}; both paths are required")
        result[old.strip()] = str(Path(new.strip()).expanduser())
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    export_parser = commands.add_parser("export", help="create a portable config bundle")
    export_parser.add_argument("--output", type=Path, required=True)
    import_parser = commands.add_parser("import", help="restore a bundle and remap model paths")
    import_parser.add_argument("bundle", type=Path)
    import_parser.add_argument("--models-dir", type=Path, help="search this directory recursively by model filename")
    import_parser.add_argument("--map", action="append", default=[], metavar="OLD_PATH=NEW_PATH")
    import_parser.add_argument("--control-plane", default="http://127.0.0.1:8010")
    import_parser.add_argument("--no-sync", action="store_true", help="write config only; do not call the control plane")
    sync_parser = commands.add_parser("sync", help="sync imported routing to the running control plane")
    sync_parser.add_argument("--control-plane", default="http://127.0.0.1:8010")
    args = parser.parse_args(argv)
    try:
        if args.command == "export":
            export_bundle(args.output)
        elif args.command == "import":
            import_bundle(args.bundle, args.models_dir, parse_maps(args.map), args.control_plane, not args.no_sync)
        else:
            print(_sync_to_control_plane(args.control_plane))
    except (OSError, ValueError, zipfile.BadZipFile, json.JSONDecodeError) as exc:
        print(f"portable migration failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
