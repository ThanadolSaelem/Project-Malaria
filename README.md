# Project-Malaria

Unified AI-assisted security assessment, compliance tracking, exploit verification, and reporting workspace built around ARTEX, LiteLLM, HexStrike, ScopeSentry, Report Studio, and Unified Web.

## Prerequisites

- **Docker** & **Docker Compose** (v2)
- **Python 3.10+** (standard library only on host)
- **Optional (`llama.cpp` / `llama-server`)**: required only if running local GGUF models on Apple Silicon Metal GPU or local CUDA/CPU

## Quick Start (New Machine)

### 1. Clone & Prepare Environment

```bash
git clone https://github.com/ThanadolSaelem/Project-Malaria.git
cd Project-Malaria
cp pipeline/.env.example pipeline/.env
```

Edit `pipeline/.env` to add any cloud provider API keys (`NVIDIA_API_KEY`, `GROQ_API_KEY`, `CEREBRAS_API_KEY`, `OPENROUTER_API_KEY`) and update `HR_AUTH_USER` / `HR_AUTH_PASSWORD` if needed.

### 2. Start All Services

**macOS (Apple Silicon / arm64):**

```bash
cp pipeline/mac/llama.env.example pipeline/mac/llama.env   # optional: point GGUF paths for local llama-server
./pipeline/mac/start.command --build
```

**Linux / Ubuntu / Kali / WSL2 (`x86_64` or `arm64`):**

```bash
./pipeline/start-linux.sh
```

**Windows 10/11 (PowerShell + Docker Desktop using Linux containers):**

```powershell
powershell -ExecutionPolicy Bypass -File .\pipeline\start-windows.ps1
```

The Windows launcher starts the host Control Plane and brings up the Docker Compose `--profile full` stack. Install Python 3.10+ and Docker Desktop first; local inference additionally needs a Windows-compatible `llama-server.exe` build and Windows paths to the model files. WSL2 is still an option: clone the repository inside the WSL filesystem and use `pipeline/start-linux.sh` there.

> macOS, Linux/WSL2, and Windows startup scripts launch the host Control Plane (`:8010`) and bring up the Docker Compose `--profile full` stack automatically.

### 3. First-Time Configuration

1. Open Unified Web at `http://127.0.0.1:3000`.
2. Go to `/models` (**Model Studio**) to configure local GGUF models or cloud provider routing.
3. Go to `/system/llm` and create/configure an ARTEX LLM profile pointing to `http://litellm:4000/v1` (with your chosen model alias, e.g., `big-brain` or `cybermodel`).

## Model Selection Guide (Including 4GB VRAM / 16GB RAM)

See [`MODEL-GUIDE.md`](./MODEL-GUIDE.md) for tested model presets and `llama-server` flags across hardware tiers:

- **4GB VRAM + 16GB RAM (Local 100% — run 1 `llama-server` port only):**
  - Fast (100% VRAM): `Qwen3-4B-Q4_K_M.gguf` (`-ngl 99 -fa on -ctk q8_0 -ctv q8_0 -c 16384`)
  - Smarter (VRAM + RAM split): `Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf` or `Qwen3-8B-Q4_K_M.gguf` (`-ngl 22 -fa on -ctk q8_0 -ctv q8_0 -c 16384`)
- **4GB VRAM + 16GB RAM (Hybrid):** Cloud API Planner/Worker via LiteLLM + Local `Qwen2.5-3B-Instruct-Q4_K_M.gguf` summarizer
- **High-RAM Mac / 16–48GB+ GPU:** `sergiogmn/Inkling-2-Mini-Cyber-GGUF` vs `Cyber-Tiel-Coder-35B-A3B`

## Migrating Playbooks Between Machines

Playbooks are stored in PostgreSQL (`pgvector`) rather than Git. To move them to a new machine:

1. Open **Agents & Tools → Playbooks** (`http://127.0.0.1:3000/system/playbooks`).
2. Click **Export JSON** on the source machine to download `malaria-playbooks-YYYY-MM-DD.json`.
3. Click **Import JSON** on the new machine to restore all playbooks with automatic `pgvector` re-indexing and deduplication.

## Migrating Model Studio Between Mac and Windows

The Model Studio role and slot selections live in the ignored, machine-specific `pipeline/model-studio.json`. A Git clone alone does not transfer them. Export a portable bundle on the source machine:

```bash
python pipeline/portable_migrate.py export --output ../project-malaria-model-config.zip
```

On the destination Mac or Windows machine, clone the repository, install its prerequisites, copy the ZIP over, and put the model files in a local folder. Import the saved settings and search that folder recursively:

```bash
python pipeline/portable_migrate.py import /path/to/project-malaria-model-config.zip --models-dir /path/to/models
```

On Windows, use Windows paths, for example `python pipeline\portable_migrate.py import D:\transfer\project-malaria-model-config.zip --models-dir D:\Models`.

### How model path matching works

Import keeps a saved model path if that exact path already exists on the destination. Otherwise, it searches `--models-dir` recursively using the filename, compared without case sensitivity. A single match is selected automatically. If there is no match, the old path remains and the tool reports that it needs attention.

When multiple files have the same filename, the tool does **not** choose one. It keeps the old path and prints an `Ambiguous model path` warning. Resolve each ambiguous path with an exact mapping from the saved path to the destination file, or choose the file in Model Studio. For example:

```bash
python pipeline/portable_migrate.py import ../project-malaria-model-config.zip --models-dir /Users/you/Models \
  --map "D:\\OldModels\\model.gguf=/Users/you/Models/Qwen/model.gguf"
```

`OLD_PATH` must exactly match the path stored in the bundle. Filename matching does not compare model contents or hashes, so if the folder contains one same-named file, that file is treated as the match.

Import backs up an existing local config, rediscovers `llama-server` on the destination, and resets database-specific ARTEX profile IDs to automatic routing. If the Control Plane was not running during import, start the stack and run `python pipeline/portable_migrate.py sync`.

The bundle contains sanitized Model Studio settings only. It does **not** transfer `.env`/API secrets, GGUF or other model weights, PostgreSQL/ARTEX databases, playbooks, assessment/task data, or logs. Re-create `pipeline/.env` from `.env.example` and add secrets locally; copy model files separately; use the Playbooks export/import above for playbooks. This is not a full machine image or database backup.

## What Stays Local (Gitignored)

The following files are machine-specific or sensitive and intentionally excluded from Git:

- **Secrets & local configs**: `pipeline/.env`, `pipeline/mac/llama.env`, `pipeline/mac/llama.studio.env`, `pipeline/model-studio.json`
- **Local GGUF model weights**: downloaded `.gguf` / `mmproj` files referenced by `llama-server`
- **Assessment artifacts & DB state**: `pipeline/evidence/`, `pipeline/reports/`, `pipeline/captures/`, `pipeline/artex/data/`, `pipeline/scopesentry/data/`, `logs/`
- **Private report templates & learned artifacts**: `pipeline/reporting/templates/` (retained `.docx` templates), `pipeline/compliance_templates/*.json`, `pipeline/report-studio-data/`, and auto-learned `learned-*` skills
