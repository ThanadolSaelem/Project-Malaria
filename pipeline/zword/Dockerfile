# =============================================================================
# Zword v0.2.4 — Native Rust Reverse Engineering Engine + MCP Server
# -----------------------------------------------------------------------------
# Replaces the legacy 4.7 GB REA (Ghidra/JDK/Node) container with Zword's
# single-binary native Rust engine:
#   - Built-in decompiler (ELF, PE/DLL/SYS/EFI, Mach-O, IPSW, kernelcache,
#     dyld shared cache, IMG4/iBoot/SEP/APFS, APK/DEX/JNI, Java JAR, .NET CIL,
#     WebAssembly, ISO/console, raw Cortex-M/m68k firmware)
#   - 15+ ISAs, safe IR emulator (emulate_function — never executes targets),
#     built-in binary diffing (diff_binaries), byte/instruction/constant search
#   - Wrapped in zword_mcp_router.py (3 meta-tools over streamable-HTTP :8007/mcp)
#     for ~99% context savings and seamless Docker service networking.
# =============================================================================
FROM rust:slim AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock build.rs build-commit.txt LICENSE README.md ./
COPY src ./src

# Build release binaries for zword CLI + zword-mcp server (native platform arch)
RUN cargo build --release --locked --bin zword --bin zword-mcp \
    && strip target/release/zword target/release/zword-mcp

FROM debian:trixie-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_BREAK_SYSTEM_PACKAGES=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates file python3 python3-pip \
    && pip3 install --no-cache-dir "mcp>=1.8,<2" \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/target/release/zword /usr/local/bin/zword
COPY --from=builder /src/target/release/zword-mcp /usr/local/bin/zword-mcp
COPY skills/zword /opt/zword/skills/zword

# Content-addressed store (private perms) lives outside --import-root (/work)
RUN mkdir -p /var/lib/zword-store /work/targets /work/artex-data /work/workspace /app \
    && chmod 700 /var/lib/zword-store

WORKDIR /work

EXPOSE 8007
CMD ["python3", "/app/zword_mcp_router.py"]
