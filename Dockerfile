FROM ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f AS uv
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

# Remediation needs to check a unified diff offline against the pinned source.
RUN apt-get update && apt-get install -y --no-install-recommends diffutils patch && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app/agent
COPY pyproject.toml uv.lock ./
RUN --mount=from=uv,source=/uv,target=/usr/local/bin/uv \
    uv sync --locked --no-dev --no-cache --python /usr/local/bin/python3.12

# The named input context contains only target.tar from git archive <commit>.
# Read the revision from that same archive so metadata follows its contents.
RUN --mount=from=target_archive,source=/target.tar,target=/tmp/target.tar python - <<'PY'
from pathlib import Path
import re
import tarfile

with tarfile.open("/tmp/target.tar") as archive:
    commit = archive.pax_headers.get("comment", "")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("expected target.tar from git archive of a commit")
    archive.extractall("/target", filter="data")
Path("/app/target-commit").write_text(commit + "\n", encoding="ascii")
PY

RUN groupadd --gid 1000 sandbox && \
    useradd --uid 1000 --gid sandbox --home-dir /sandbox --create-home sandbox && \
    install -d -o sandbox -g sandbox /sandbox/work
ENV PATH="/app/agent/.venv/bin:${PATH}" \
    SYSTEM_PYTHON="/usr/local/bin/python3.12" \
    HOME="/sandbox"
COPY configs/ /app/agent/configs/
COPY hw2_server.py hw2_staging.py hw2_source.py hw2_scan.py hw2_patch.py hw2_host.py mcp.json /app/agent/
COPY hw2-agent hw2_cli.py hw2_case.py hw2_example.py hw2_runtime.py hw2_worker.py \
     hw2_action_worker.py hw2_action_child.py hw2_provider.py hw2_artifacts.py *.schema.json /app/agent/
COPY examples/codeact-display.zip examples/codeact-note.zip /app/agent/examples/
COPY prompts/codeact.md /app/agent/prompts/codeact.md
COPY scripts/run_first_codeact_finding.py scripts/profile_codeact_worker.py /app/agent/scripts/
USER 1000:1000
WORKDIR /sandbox/work
