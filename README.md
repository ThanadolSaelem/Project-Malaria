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

> Both startup scripts launch the host Control Plane (`:8010`) and bring up the Docker Compose `--profile full` stack automatically.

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

## What Stays Local (Gitignored)

The following files are machine-specific or sensitive and intentionally excluded from Git:

- **Secrets & local configs**: `pipeline/.env`, `pipeline/mac/llama.env`, `pipeline/mac/llama.studio.env`, `pipeline/model-studio.json`
- **Local GGUF model weights**: downloaded `.gguf` / `mmproj` files referenced by `llama-server`
- **Assessment artifacts & DB state**: `pipeline/evidence/`, `pipeline/reports/`, `pipeline/captures/`, `pipeline/artex/data/`, `pipeline/scopesentry/data/`, `logs/`
- **Private report templates & learned artifacts**: `pipeline/reporting/templates/` (retained `.docx` templates), `pipeline/compliance_templates/*.json`, `pipeline/report-studio-data/`, and auto-learned `learned-*` skills
