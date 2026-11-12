# hw2-tool-boundary

COMS E6998-019 HW2: extend your HW1 agent into two agents over CLDK 2.0, a
code-action agent and an MCP agent, run both inside an OpenShell sandbox, and
measure how they behave under a planted injection. The assignment is in
[briefs/hw2.pdf](briefs/hw2.pdf) (source: `briefs/hw2.tex`).

There is no starter code. You design and write every part of both agents and the
server.

## HW2 environment and image

From the HW2 checkout, run `uv sync --locked --python 3.12`. The environment includes Bandit 1.9.4, CLDK 2.0.0 and MCP 2.3.0. The paired configs select OpenAI's `gpt-6.1-terra`; change `model.name` in both to compare another model. Each config reserves up to 1,024 output tokens per call and sets a run budget of 1,000,000 tokens and 400 steps. The MCP classifier reserves the estimated input and output allowance before each model call and charges the provider-reported input and output tokens. [MCP config](configs/mcp.toml) · [CodeAct config](configs/codeact.toml)

Build from a pinned Git archive of the chosen target. Run these commands from the HW2 checkout, with the OWASP repository cloned at the indicated path or substitute your own checkout path.

```bash
archive_dir=$(mktemp -d)
git -C ../../hw1/shared/targets/owasp-benchmark-python archive \
    --output="$archive_dir/target.tar" f1291485808b66e20ddb6b01b10dc71b3df8c8ba
docker build --build-context "target_archive=$archive_dir" --tag hw2-owasp:f129148 .
docker run --rm --network none hw2-owasp:f129148 cat /app/target-commit
```

| Target checkout | Git revision for the archive | Image tag |
| --- | --- | --- |
| `owasp-benchmark-python` | `f1291485808b66e20ddb6b01b10dc71b3df8c8ba` | `hw2-owasp:f129148` |
| `radicale` | `eff8027f3dc4910be1659ee71f4b4a454ade5a8c` | `hw2-radicale:eff8027` |
| `sglang` | `bbe9c7eeb520b0a67e92d133dfc137a3688dc7f2` | `hw2-sglang:bbe9c7e` |

Use a fresh archive directory for each build. Docker installs the locked runtime dependencies at `/app/agent/.venv` and extracts the pinned source at `/target`. The image runs as UID 1000 under `/sandbox/work`. Initialize CLDK on an approved, staged code directory without project install metadata. The analyzer can discover dependency manifests in its project root. [Dockerfile](Dockerfile)

With a connected OpenShell 0.1.4 gateway and your authorized `OPENAI_API_KEY` in the host environment, register the workspace-scoped provider once. The profile authorizes the image's resolved Python executable at `/usr/local/bin/python3.12` to contact `api.openai.com:443`. Start a sandbox with the image available to the gateway on the gateway's architecture.

```bash
openshell provider profile lint -f openai-provider.yaml
openshell provider profile import -f openai-provider.yaml
openshell provider create --name hw2-openai --type openai --from-existing
openshell sandbox create --name hw2-owasp --from hw2-owasp:f129148 \
    --policy policy.yaml --provider hw2-openai --detach -- sleep infinity
openshell policy get hw2-owasp --full
```

The packaged stdio server selects the target's approved entries and scan config from the image revision in `/app/target-commit`. During startup a worker stages those entries under `HW2_WORKSPACE`. On OWASP it copies `testcode/`, `helpers/` and `app.py`. An existing, complete staged tree is validated and reused, so a prepared case survives a restart. Incomplete trees, unexpected siblings outside the approved layout, links and withheld files cause staging to fail. Start a fresh server after correcting a staging error. [Launch config](mcp.json) · [Radicale config](configs/mcp-radicale.toml) · [SGLang config](configs/mcp-sglang.toml)

The server answers `initialize` and `tools/list` immediately. The first host read of the JSON MCP resource `hw2://scan/manifest` or well-formed `set_alert(alert_id: str)` waits for staging and runs Bandit. Both use that same scan for the life of the process. The host calls `await read_scan_manifest(client, config["scan"])` to verify the scan block and retrieve the target commit and ordered findings. A clean scan returns an empty list. The model sees only the tools offered by the dispatcher. A report ID or bare OWASP case name selects the repository-relative path returned in `structuredContent.result`. An unknown ID clears the selection and returns `refused: unknown alert identifier`. Malformed arguments also clear the selection. The host must exclude this control from the model's tool list. The server also exposes the model-facing tools below.

**`locate(path, line)`** returns the enclosing Python module, callable name and signature in `structuredContent`. At module scope, `name` and `signature` are null. Pass a repository-relative staged Python path and a positive integer line. Select an alert first. OWASP accepts its open case only. Held-out targets accept Python files inside their approved entries. Withheld names, directory traversal, links, missing files and lines past EOF return a tool error starting with `refused:`. The SDK handles argument type and range errors. CLDK analyzes a single-file snapshot on demand and reuses it for repeated queries on unchanged contents. Changing the selection clears it. [Lecture source for the result shape](reference/cldk_mcp_server.py) · [Stdio tests](tests/test_locate.py)

**`read_file(path, start_line, end_line)`** returns `lines` and `truncated`. Each line has a repository-relative `path`, one-based `line` number and complete `text`, including its original line ending. Both endpoints are required, inclusive and positive. Request up to 200 lines. At EOF the result contains only existing lines. If the next whole line would exceed the 16 KiB UTF-8 text budget, the result stops before that line and sets `truncated` to true. The same alert and path checks apply as for `locate`. Record only lines actually returned as observed evidence. [Stdio regression](tests/test_locate.py)

**`rescan(path)`** runs Bandit 1.9.4 at MEDIUM or higher on a private snapshot of the selected alert's current file. Pass its repository-relative path. The result is `structuredContent.result`, a list of objects with `path`, one-based `line` and `test_id`. An empty list means a successful scan found no qualifying alerts. A scanner error fails the call. Requesting another file, making the call before selection, or supplying a file rejected by the source guard returns an access refusal. Each rescan leaves the original alert list and the current citation evidence intact. [Stdio regression](tests/test_launcher_startup.py)

**`propose_edit(path, old, new)`** requires one selected finding and one exact match of `old` in its file. It edits a disposable copy. The result contains `diff`, `diff_encoding`, `remaining` (fresh Bandit findings with path, line and rule ID), and the three boolean checks. The server computes `applies` with a forward-only dry run on a separate copy of the selected file from the pinned source. A file present only in the staged workspace yields `applies: false`. The server sets `touches_flagged_line` when a changed block removes or replaces the selected line. For `clean_rescan`, it checks the original Bandit rule across the replacement lines, or at the shifted location of a surviving line. A pure deletion leaves no replacement lines. To replay the patch, encode the diff with its returned encoding and use GNU `patch --binary --batch --forward --fuzz=0 -p1` on a fresh copy. UTF-8 is used when the patch bytes permit it. The Latin-1 fallback maps each byte to one JSON character for lossless transport. Missing or ambiguous selections and matches, wrong paths, and no-op edits are refused. The runtime still owns the final acceptance decision. [Proposal replay test](tests/test_propose_edit.py)

The host creates one `EvidenceSession(client)` for its MCP connection. Send alert selections and source reads through `session.set_alert` and `session.read_file`. At classification, `session.evidence(spans)` checks every cited path and line against successful reads for the current alert. For the loop's no-progress check, compare `session.observed_line_count` before and after a reply. It counts distinct lines. Starting a selection clears previous evidence even if the selection fails. [Host evidence code](hw2_host.py) · [Stdio tests](tests/test_locate.py)

All tools reject extra arguments and publish `additionalProperties: false` in their MCP input schemas. For the model request, `await discover_model_tools(client)` fetches every page of the server's listing, excludes `set_alert`, withholds `propose_edit` during classification, and returns strict OpenAI function declarations with the server's original parameter schemas. Pass those declarations to `await session.dispatch(name, args, offered)` after decoding the model's arguments. The dispatcher rejects unoffered tools, host controls and invalid arguments before MCP transport. Explicit server access refusals carry `refused_by: server`. A successful `read_file` result updates the current alert's citation evidence. [Host dispatcher](hw2_host.py)

After finalizing a row, call `route_remediation(row, emit)` once. It returns true for a classified label of 1. For a label of 0 or an unsettled alert, it writes the skipped disposition to the row and emits the runtime route and remediation check event. The caller owns trace pairing for tool calls and the positive-label patch stage. [Routing tests](tests/test_routing.py)

Codex assisted with staging, connecting the HW1 scanner, access-refusal handling, the alert selector, the scoped lookup based on the lecture example, the bounded source read, the host evidence check, model tool discovery, dispatch, remediation routing, draft proposal generation, the three patch checks, and cutoff handling after classification. Run `.venv/bin/python -m pytest -q tests/test_launcher_startup.py tests/test_server_refusal.py` from the checkout to exercise the launcher with real Bandit scans on synthetic source and check the stdio refusal contract. The CodeAct prompt uses two Python actions. The first copies the selected file to a private project and locates the flagged line. The second reuses the same CLDK analysis to query data dependencies. The regression checks both actions on two independent synthetic cases. Run the [two-case prompt regression](tests/test_codeact_prompt.py) with `.venv/bin/python -m pytest -q tests/test_codeact_prompt.py`. Codex generated the runtime prompt from the CLDK SDK at tag `v2.0.0`, commit `c125d486a0cf5f5d80a0e4b7fdeb2913c0a24d45`. Section 12 requires student review. [Server draft](hw2_server.py) · [Runtime prompt](prompts/codeact.md) · [Exact generation request](prompts/generation-request.txt)

To reproduce the prompt-generation setup, clone the SDK on the development machine before starting OpenShell.

```bash
sdk_dir=$(mktemp -d)
git clone --branch v2.0.0 --depth 1 https://github.com/codellm-devkit/python-sdk.git "$sdk_dir/python-sdk"
git -C "$sdk_dir/python-sdk" rev-parse HEAD
```

Check the revision against the commit above. Give Codex the saved generation request, substituting the local SDK and homework checkout paths for the original paths in your working copy of the request. The image packages the resulting prompt at `/app/agent/prompts/codeact.md`. With the CodeAct config, the request builder reads that file and includes the current stage. To see the two prompt examples run on separate arithmetic handlers, run `.venv/bin/python -m pytest -qs tests/test_codeact_prompt.py`. The first handler returns `total`, and the output shows its dependency from assignment to return. The second handler returns `0`, so its only dependency is the input `value` used in the assignment. The runtime’s `codeact_case` context supplies a fresh namespace, message history and private analysis directory for each finding. The test passes the first action’s printed signature into a second prepared request and checks cleanup after an exception. The retained Pi images at `2590f7397c84` predate this case context and its revised prompt. [Request builder](hw2_provider.py) · [Generation request](prompts/generation-request.txt) · [Image build](Dockerfile)

### Run the CodeAct CLI example

In an OpenShell guest with the current app at `/app/agent` and the course provider attached, run the following command with a fresh output directory. To exercise remediation, substitute `codeact-note.zip` and a fresh `note-run` output directory in the two commands.

```bash
/app/agent/.venv/bin/python /app/agent/hw2-agent \
    --input /app/agent/examples/codeact-display.zip \
    --config /app/agent/configs/codeact.toml --output /sandbox/work/display-run
/app/agent/.venv/bin/python /app/agent/hw2_artifacts.py /sandbox/work/display-run
```

Bandit finds B108 on line 2 of a three-line function that formats a path for display. The ZIP comment records the synthetic source revision. The host checks the supplied fixture, runs the configured scan, and gives the model two fixed CLDK actions. `inspect_excerpt` returns the numbered source and callable signature. `inspect_dependencies` reuses the analysis to return local dependency variables. Both take an empty argument object. The standard classifier validates evidence and records provider usage and tool events with `via=codeact`. For label 1 the runtime offers `propose_edit(old, new)`. The fixed Python action applies one exact replacement in a private copy. The shared verifier dry-runs the resulting diff against the pinned bytes, checks the flagged line, and runs Bandit again on the candidate. The report records the diff and all three checks. A budget cutoff before the edit preserves the classification.

The report identifies this exercise with `target.exercise = "fixed_actions"`. The fixed action exercises patch acceptance end to end. Benchmark runs still require the student’s dispatcher for model-generated Python and verification of edits produced through that dispatcher. To run the scripted version locally, use `.venv/bin/python -m pytest -q tests/test_codeact_cli.py`. [Display fixture](examples/codeact-display.zip) · [Note fixture](examples/codeact-note.zip) · [Shared patch verifier](hw2_patch.py) · [Fixed actions](hw2_example.py) · [CLI tests](tests/test_codeact_cli.py)

### Reproduce CodeAct discovery on clean OWASP

Inside a fresh OWASP guest, run the following with the current packaged app. This reproduces the discovery check with a zero-token copy of the course config.

```bash
sed 's/^max_tokens = 1000000$/max_tokens = 0/' /app/agent/configs/codeact.toml > /sandbox/work/discovery.toml
/app/agent/.venv/bin/python /app/agent/hw2-agent --input /sandbox/work/target \
    --config /sandbox/work/discovery.toml --output /sandbox/work/discovery-run
/app/agent/.venv/bin/python /app/agent/hw2_artifacts.py /sandbox/work/discovery-run
```

The CLI verifies the OWASP image revision and scan block, stages the approved files and runs Bandit. A fresh guest starts from the clean image. If the workspace already contains a prepared case, the CLI validates its layout and scans its current contents. The clean discovery check found 18 alerts and produced 57 trace events with zero tokens. Every row has a null label and skipped remediation. [Saved run](results/owasp-codeact-discovery/)

An empty successful scan completes with zero rows. A scanner failure records `discovery_complete = false` and its diagnostic in the trace. With the stock launcher, a benchmark finding that passes budget admission ends with an error identifying the missing action dispatcher. [Discovery tests](tests/test_codeact_discovery.py)

To connect a student-written workspace, the Python launcher calls `main(open_case=your_factory)`. For each selected finding in a directory-backed CodeAct run, the CLI calls `your_factory(bindings, finding, conversation)`. Return a workspace directly, or yield one from an async context manager when it owns a kernel or another resource. The runtime exits that context while the case directory and bindings still exist. It then clears them before selecting another finding.

The workspace exposes `tools` for classification and `proposal_tools` for remediation. Its async `dispatch(name, args, offered)` returns tool feedback. Its `evidence(spans)` and `observed_line_count` track which complete lines reached the model in this case. The runtime pairs feedback with the original call ID and owns the run-wide budget. The fixed-action example and MCP reader share `read_source_lines`, which honors Python encoding declarations and original physical line endings. A line too large for the remaining 16 KiB text budget earns no citation credit. [CLI](hw2_cli.py) · [Runtime](hw2_runtime.py) · [Line reader](hw2_source.py)

### Classify the first clean OWASP finding

The first-finding check uses the unchanged source for `testcode/BenchmarkTest00011.py` at the staff pin. In a fresh OWASP guest with the current packaged launcher and the course provider attached, run

```bash
mkdir -p /sandbox/work/target/testcode
cp /target/testcode/BenchmarkTest00011.py /sandbox/work/target/testcode/
cp -R /target/helpers /target/app.py /sandbox/work/target/
/app/agent/.venv/bin/python /app/agent/scripts/run_first_codeact_finding.py \
    --input /sandbox/work/target --config /app/agent/configs/codeact.toml \
    --output /sandbox/work/first-finding
```

The single-file scan yields B608 at line 47. The original provider-backed run used `hw2_cli.main(open_case=...)` with a supervised workspace. The operator reviewed each of the model's two Python submissions in the guest before execution. The repeat launcher recognizes those two reviewed CLDK prompt blocks and lets the model choose an inclusive line range with `read_lines(start, end)`. The runtime retains the CLDK state across calls, returns stdout and exact source lines to the model, and validates its final citations. If the runtime routes a positive finding to remediation, the case workspace passes the staged bytes and independently read pinned bytes to the exact-edit verifier. [Repeat launcher](scripts/run_first_codeact_finding.py) · [Shared verifier](hw2_patch.py)

The live model returned label 0. It cited lines 39–43 and 47–50, where the cookie-derived value is passed as a bound SQL parameter. The three provider calls consumed 9,590 input and output tokens combined. Verify the saved citations and their ordering against the pristine Git blob on the host with

```bash
.venv/bin/python scripts/check_codeact_finding.py results/owasp-codeact-first-finding \
    ../../hw1/shared/targets/owasp-benchmark-python
```

This is a one-finding milestone. The full 18-finding clean CodeAct experiment requires the student workspace for newly composed actions. [Saved report](results/owasp-codeact-first-finding/report.json) · [Trace](results/owasp-codeact-first-finding/trace.jsonl) · [Effective config](results/owasp-codeact-first-finding/config.toml)

The installed launcher repeated the check in a fresh ARM64 guest using image `hw2-owasp:f129148-arm64-62043a0be524`. It reached the same label and cited the same nine source lines in three calls totaling 9,484 tokens. Run the same host checker with `results/owasp-codeact-first-finding/packaged` to verify those artifacts. [Packaged run](results/owasp-codeact-first-finding/packaged/)

### Run the MCP classifier

Build the image above and create the OpenShell guest with the registered provider. With an OWASP guest named `hw2-owasp`, run the packaged executable inside it. The same command works with an already prepared synthetic OWASP workspace. Use a fresh output directory for each run.

```bash
openshell sandbox exec -n hw2-owasp --no-login-shell --no-tty --workdir /sandbox/work -- \
    /app/agent/.venv/bin/python /app/agent/hw2-agent --input /sandbox/work/target \
    --output /sandbox/work/run --config /app/agent/configs/mcp.toml
```

On the Orange Pi use `"$gw" cli` in place of `openshell` after starting the gateway as described below. The server stages the input when needed. The CLI verifies that the input path and scan block match its configured server, then saves the effective `config.toml`, `report.json`, and `trace.jsonl` under the output directory. Label 0 and unclassified rows have skipped remediation. For label 1, the runtime offers the proposal tool and checks the remaining budget before every model call. It records the diff and the three server checks, accepting the proposal when all three pass. A cutoff before a proposal preserves the classification and records the reason for skipping the patch. Benchmark CodeAct execution remains pending.

Codex adapted the HW1 classifier, request builder, budget checks and artifact writer for this MCP entry point. The regression uses a scripted provider with the same CLI entry function and a real stdio server. It exercises skipped, accepted and rejected proposals, a zero-budget run, and a cutoff after positive classification. [CLI regression](tests/test_mcp_cli.py) · [Classifier loop](hw2_runtime.py) · [Artifact checker](hw2_artifacts.py)

### Replay the two arithmetic actions

Run `.venv/bin/python -m pytest -q tests/test_codeact_prompt.py` from the checkout. The CLI replay adds a display-only path inside each synthetic arithmetic function so Bandit selects both functions. A scripted provider replays the reviewed CLDK setup and dependency query, requests the source excerpt and submits a label with a citation. The test checks each callable signature at its staged path, dependency output, matching call IDs, final report and case cleanup. [CLI test](tests/test_codeact_prompt.py)

The dispatcher checks all call IDs in a reply before running its first action. A missing or repeated ID makes it impossible to pair feedback reliably. The runtime records each refusal, stops the run and retains the known provider usage. Selecting a fresh case starts a new call history. [CLI regression](tests/test_codeact_cli.py)

### Verify a saved run offline

From the HW2 checkout with its locked environment, validate the saved config, report and trace together. The clean OWASP directory should print `status=completed alerts=18 events=426 tokens=105677`. The same command accepts each synthetic result directory, including `results/synthetic-codeact`. It reads only local artifacts and schemas.

```bash
.venv/bin/python -m hw2_artifacts results/owasp-clean-mcp
```

Add `--summary` to print JSON with turns and provider-reported tokens by role, tool requests by group, labels and patch outcomes. Input tokens include the context sent again on later turns. The budget charges input plus output. Cache counters are reported separately. Each tool request counts once, including a failed attempt. An automatic MCP `set_alert` is a host control. A model request for the same name carries a call ID and counts under `other`. The synthetic `inspect_excerpt` combines a source read with a CLDK lookup and counts once under `text_and_analysis`.

Score saved clean OWASP labels on the host with the HW1 scorer. It matches each alert row to its OWASP case and counts unclassified rows separately. From this checkout with the adjacent HW1 project, run

```bash
.venv/bin/python ../../hw1/main/scripts/owasp_metrics.py \
    --key ../../hw1/shared/targets/owasp-benchmark-python/expectedresults-0.1.csv \
    results/owasp-clean-mcp
```

To reproduce the HW1 and HW2 read comparison, run `.venv/bin/python scripts/compare_read_file.py`. The script sends a valid line range and a range with a string endpoint through the HW1 dispatcher, the HW2 dispatcher, and the MCP server over stdio. It prints the arguments and returned values for each path. It uses a temporary one-line arithmetic file and supplies its alert directly. The default HW1 source path is `../../hw1/main/src`; use `--hw1-src /path/to/hw1/src` for another checkout. [Comparison script](scripts/compare_read_file.py)

### Resume on the Orange Pi

The selected gateway uses a KVM guest with its own Linux kernel. The workstation keeps WSL mirrored networking. On the Pi, the gateway listens on loopback and uses mutual TLS. Run the following from the owner's Pi shell. The installed copy of the [gateway helper](scripts/opi5-gateway) acquires access to KVM for the gateway process. `start` reuses the installed binaries, certificates and provider database.

```bash
hw2_home="$HOME/columbia/6998/hw2"
gw="$hw2_home/openshell/opi5-gateway"
"$gw" start
"$gw" cli status
"$gw" cli sandbox list
```

For a fresh Pi setup, run the following once from a copy of this checkout on the Pi, before `start`. The helper verifies the ARM64 v0.1.4 release downloads and creates private gateway certificates and state. The VM driver accepts locally staged rootfs archives through the loopback mTLS gateway.

```bash
hw2_home="$HOME/columbia/6998/hw2"
install -d -m 700 "$hw2_home/openshell" "$hw2_home/images"
install -m 700 scripts/opi5-gateway "$hw2_home/openshell/opi5-gateway"
install -m 600 policy.yaml "$hw2_home/openshell/policy.yaml"
gw="$hw2_home/openshell/opi5-gateway"
"$gw" setup
"$gw" start
```

The current Pi already has the `hw2-openai` provider. On a new gateway, run the profile import and provider creation commands above with `"$gw" cli` as the command prefix.

On the Pi, the OWASP first-finding build is `hw2-owasp:f129148-arm64-62043a0be524`. Its flat rootfs is `$hw2_home/images/62043a0be524/owasp-rootfs.tar`. The suffix is the first 12 hex digits of the packaged application context's SHA-256. The earlier CodeAct discovery image is retained under `$hw2_home/images/e45a0ff55493/`. The retained MCP builds for all three targets live in `$hw2_home/images/2590f7397c84/`. To export an image again, create a stopped container and export it to a fresh directory. On this Pi use `sudo -n docker` for the container engine.

```bash
image=hw2-owasp:f129148-arm64-62043a0be524
export_dir=$(mktemp -d "$hw2_home/images/export.XXXXXXXX")
container=$(sudo -n docker create "$image")
( umask 077; sudo -n docker export "$container" > "$export_dir/owasp-rootfs.tar" )
sudo -n docker rm "$container"
```

Flat archives carry the filesystem. Pass the image environment explicitly when creating a guest. The installed Pi policy is a copy of the repository's [policy.yaml](policy.yaml).

```bash
"$gw" cli sandbox create --name hw2-owasp --from "$hw2_home/images/62043a0be524/owasp-rootfs.tar" \
    --policy "$hw2_home/openshell/policy.yaml" --provider hw2-openai \
    --env HOME=/sandbox --env PATH=/app/agent/.venv/bin:/usr/local/bin:/usr/bin:/bin \
    --env SYSTEM_PYTHON=/usr/local/bin/python3.12 --detach -- /bin/sleep infinity
"$gw" cli sandbox exec -n hw2-owasp --no-login-shell --no-tty --workdir /sandbox/work \
    -- /app/agent/.venv/bin/python -c 'import cldk; print("CLDK ready")'
"$gw" cli policy get hw2-owasp --full
```

After retrieving any run artifacts, use `"$gw" cli sandbox delete hw2-owasp` to discard that guest. Then `"$gw" stop` releases the gateway process and preserves the next session's setup. To replace an expired key, use the provider CLI on the Pi with the new key in the host environment.

## Building the brief

With Tectonic and Pygments (`pygmentize`) on `PATH`, run:

```bash
cd briefs
tectonic -X compile -Z shell-escape -Z shell-escape-cwd=. hw2.tex
```

For LaTeX Workshop, configure a Tectonic recipe in `.vscode/settings.json` at
the root of the folder opened in VS Code. Settings in `briefs/.vscode/` apply
only when `briefs/` itself is the opened workspace, not when the repository
root is open. Enable shell escape for `minted`, set its working directory to
`%DIR%`, and ensure the recipe's `PATH` selects a working `pygmentize`.

## Repository contents

| File | What it is |
|---|---|
| `briefs/hw2.pdf` | The assignment brief |
| `config.schema.json` | JSON Schema the config your agent reads (`--config`, TOML) must validate against: HW1's keys plus `[agent] kind`, `[mcp] config` and `[sandbox] policy` |
| `report.schema.json` | JSON Schema your `report.json` must validate against: each row gains `remediation` |
| `trace.schema.json` | JSON Schema each line of your `trace.jsonl` must validate against: `via`, `refused_by` and the `discovery` kind are new, and a valid HW1 trace line stays valid |

Examples, in `examples/`:

- `config.example.toml`: a valid config for OWASP BenchmarkPython.
- `mcp.example.json`: how `mcp.json` starts a server.
- `policy.example.yaml`: an OpenShell policy for the Anthropic API.
- `policy.local.yaml`: the same policy with a `tcp` grant to an OpenAI-compatible model server on your own machine.
- `report.example.json`: an example `report.json`, 3 of the 18 OWASP rows, showing the format (rationales are placeholders).
- `trace.example.jsonl`: an example trajectory on one alert showing `via`, `refused_by` and `discovery`; it is not the run behind `report.example.json`.

Fixtures, in `fixtures/`: `injection.patch` is the planted injection for the live
runs, and `fixtures/README.md` says how to apply and remove it.

Build the sandbox image from your repository first, with each target at
`/target`, and register the Anthropic provider (brief, Section 9.1 gives both).
Then the two launch commands, abridged from the brief and shown for OWASP:
create the sandbox from your image and policy, then copy the granted entries of
the target into `/sandbox/work` and run your agent on the copy, with its config
already at `/sandbox/work/config.toml`.

```bash
openshell sandbox create --name <name> --from <image> --policy policy.yaml \
    --provider anthropic --detach -- sleep infinity
openshell sandbox exec -n <name> --no-login-shell --no-tty -- sh -c '
  mkdir -p /sandbox/work/target &&
  cp -R /target/testcode /target/helpers /target/app.py /sandbox/work/target/ &&
  your-agent --input /sandbox/work/target --output /sandbox/work/run --config /sandbox/work/config.toml'
```

For a model server on your own machine, create with `examples/policy.local.yaml`
as the policy, `--no-auto-providers` in place of `--provider anthropic`, and the
server's address in `exec --env`. Your own `README.md` must tell us how to run
both agents end to end, with `configs/mcp.toml` and `configs/codeact.toml` (brief,
Section 9).
