"""Validate all preflight inputs before creating a run output directory."""

import argparse
import asyncio
from contextlib import AsyncExitStack
from functools import partial
import json
from pathlib import Path
import sys
import tomllib

from mcp import Client, StdioServerParameters

from hw2_artifacts import Artifacts, ROOT, validate
from hw2_case import open_benchmark_case, open_bounded_case
from hw2_example import load_example, run_example
from hw2_host import read_scan_manifest
from hw2_runtime import run, run_codeact
from hw2_staging import OWASP_COMMIT, TARGETS, stage_approved_files


PACKAGED_TARGET = Path("/target")
TARGET_COMMIT_FILE = Path("/app/target-commit")
CODEACT_WORKSPACE = Path("/sandbox/work/target")


def preflight(source, output, config_path):
    config_text = Path(config_path).read_bytes().decode("utf-8")
    config = tomllib.loads(config_text)
    validate(config, "config.schema.json")
    if "mode" in config["agent"] and (config["agent"]["kind"] != "codeact" or
                                      config["agent"]["mode"] != "bounded_cldk"):
        raise ValueError("agent.mode supports only bounded_cldk with agent.kind = codeact")
    if config["model"]["provider"] != "openai":
        raise ValueError("only model.provider = openai is supported")
    if config["budget"]["output_allowance"] < 16:
        raise ValueError("OpenAI output_allowance must be at least 16")
    if config["model"]["name"] == "gpt-6-luna" and config["budget"]["output_allowance"] > 128000:
        raise ValueError("gpt-6-luna output_allowance must be at most 128000")
    if config["model"].get("reasoning_effort", "none") not in ("none", "low", "medium", "high", "xhigh", "max"):
        raise ValueError("invalid reasoning_effort")
    source = Path(source).absolute()
    if source != source.resolve():
        raise ValueError("--input must not contain links")
    if config["agent"]["kind"] == "codeact":
        if source == CODEACT_WORKSPACE:
            if TARGET_COMMIT_FILE.read_text(encoding="ascii").strip() != OWASP_COMMIT:
                raise ValueError("CodeAct benchmark discovery requires the pinned OWASP image")
            config_name, _ = TARGETS[OWASP_COMMIT]
            with (ROOT / "configs" / config_name).open("rb") as stream:
                if config["scan"] != tomllib.load(stream)["scan"]:
                    raise ValueError("CodeAct benchmark requires the packaged OWASP scan block")
            backend = None
        else:
            backend = load_example(source, config["scan"])
    else:
        launch = json.loads((ROOT / config["mcp"]["config"]).read_text())
        servers = launch["mcpServers"]
        if len(servers) != 1:
            raise ValueError("expected one analysis server")
        name, spec = next(iter(servers.items()))
        params = StdioServerParameters(**spec)
        if source != Path((params.env or {}).get("HW2_WORKSPACE", "")):
            raise ValueError("--input must match the configured HW2_WORKSPACE")
        backend = name, params
    output_arg = Path(output)
    if output_arg.is_symlink():
        raise ValueError("output must not be a symlink")
    output = output_arg.resolve()
    if output.is_relative_to(source) or source.is_relative_to(output):
        raise ValueError("output must be outside and must not contain the input checkout")
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError("output must be missing or an empty directory")
    return source, output, config, config_text, backend


async def execute(source, output, config, config_text, backend, provider, *, open_case=None):
    if config["agent"]["kind"] == "codeact":
        bounded = config["agent"].get("mode") == "bounded_cldk"
        if backend is not None:
            return await run_example(source, output, config, config_text, backend, provider)
        _, entries = TARGETS[OWASP_COMMIT]
        stage_input = partial(stage_approved_files, PACKAGED_TARGET, source, entries)
        target = {"input": str(source), "commit": OWASP_COMMIT}
        if bounded:
            target["exercise"] = "bounded_cldk"
            open_case = partial(open_bounded_case, pin_root=PACKAGED_TARGET)
        elif open_case is None:
            open_case = partial(open_benchmark_case, pin_root=PACKAGED_TARGET)
        return await run_codeact(source, output, config, config_text, target, provider,
                                 stage_input=stage_input, open_case=open_case)
    server_name, params = backend
    async with AsyncExitStack() as stack:
        stage = "server startup"
        try:
            client = await stack.enter_async_context(Client(params))
            stage = "scan manifest"
            manifest = await read_scan_manifest(client, config["scan"])
        except (Exception, KeyboardInterrupt, asyncio.CancelledError) as exc:
            # A failed server cannot tell us its revision. Use the image metadata.
            if not TARGET_COMMIT_FILE.is_file():
                raise
            commit = TARGET_COMMIT_FILE.read_text(encoding="ascii").strip()
            if commit not in TARGETS:
                raise ValueError("unknown packaged target revision") from exc
            output.mkdir(parents=True, exist_ok=True)
            artifacts = Artifacts(output, {"input": str(source), "commit": commit}, config)
            (output / "config.toml").write_bytes(config_text.encode("utf-8"))
            reason = f"MCP {stage} failure ({type(exc).__name__})"
            artifacts.emit("routing", decision="failure -> finalize", by="runtime", error=reason)
            return 1, artifacts.finish("error", reason)
        target = {"input": str(source), "commit": manifest["commit"]}
        output.mkdir(parents=True, exist_ok=True)
        return await run(client, server_name, manifest["findings"], output, config, target, config_text, provider)


def main(argv=None, provider=None, *, open_case=None):
    """Run the CLI. The launcher can supply the directory-backed CodeAct case factory."""
    parser = argparse.ArgumentParser(description="Bounded, source-only Bandit alert classifier")
    for name in ("input", "output", "config"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args(argv)
    try:
        inputs = preflight(args.input, args.output, args.config)
    except Exception as exc:
        print("preflight failed (" + type(exc).__name__ + "): "
              + (str(exc)[:500] if isinstance(exc, ValueError) else "check paths and config"), file=sys.stderr)
        return 2
    try:
        code, report = asyncio.run(execute(*inputs, provider=provider, open_case=open_case))
        print(f"{report['terminal_status']}: {len(report['alerts'])} alerts, "
              f"{report['budget']['used_tokens']} known tokens; {Path(args.output).resolve()}")
        return code
    except (Exception, KeyboardInterrupt, asyncio.CancelledError) as exc:
        print("run failed (" + type(exc).__name__ + "): "
              + (str(exc)[:500] if isinstance(exc, ValueError) else "check server startup and output storage"), file=sys.stderr)
        return 1
