# hw2-tool-boundary

COMS E6998-019 HW2: extend your HW1 agent into two agents over CLDK 2.0, a
code-action agent and an MCP agent, run both inside an OpenShell sandbox, and
measure how they behave under a planted injection. The assignment is in
[briefs/hw2.pdf](briefs/hw2.pdf) (source: `briefs/hw2.tex`).

There is no starter code. You design and write every part of both agents and the
server.

## HW2 environment and image

From the HW2 checkout, run `uv sync --locked --python 3.12`. The environment includes Bandit 1.9.4, CLDK 2.0.0 and MCP 2.3.0. The paired configs select OpenAI's `gpt-6.1-terra`; change `model.name` in both to compare another model. Each config reserves up to 1,024 output tokens per call and sets a run budget of 1,000,000 tokens and 400 steps. The MCP classifier reserves the estimated input and output allowance before each model call and charges the provider-reported input and output tokens. [MCP config](configs/mcp.toml) · [CodeAct config](configs/codeact.toml)

From the HW2 checkout, choose `owasp`, `radicale` or `sglang` on the first line below. The build fetches the pinned commit into a temporary bare Git repository and gives Docker a directory containing only its source archive. It requires Bash, Git and Docker with BuildKit.

```bash
target=owasp
(
    set -eu
    case "$target" in
        owasp)
            repo=https://github.com/OWASP-Benchmark/BenchmarkPython.git
            revision=f1291485808b66e20ddb6b01b10dc71b3df8c8ba ;;
        radicale)
            repo=https://github.com/Kozea/Radicale.git
            revision=eff8027f3dc4910be1659ee71f4b4a454ade5a8c ;;
        sglang)
            repo=https://github.com/sgl-project/sglang.git
            revision=bbe9c7eeb520b0a67e92d133dfc137a3688dc7f2 ;;
        *) echo "Unknown target: $target" >&2; exit 2 ;;
    esac
    image="hw2-${target}:${revision:0:7}"
    build_dir=$(mktemp -d)
    trap 'rm -rf -- "$build_dir"' EXIT
    mkdir "$build_dir/archive"
    git init --bare --quiet "$build_dir/source.git"
    git -C "$build_dir/source.git" fetch --depth 1 "$repo" "$revision"
    git -C "$build_dir/source.git" archive --output="$build_dir/archive/target.tar" "$revision"
    docker build --build-context "target_archive=$build_dir/archive" --tag "$image" .
    test "$(docker run --rm --network none "$image" cat /app/target-commit)" = "$revision"
    echo "Verified $image at $revision"
)
```

Docker installs the locked runtime dependencies at `/app/agent/.venv` and extracts the pinned source at `/target`. The image runs as UID 1000 under `/sandbox/work`. Initialize CLDK on an approved, staged code directory without project install metadata. The analyzer can discover dependency manifests in its project root. [Dockerfile](Dockerfile)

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

Codex assisted with staging, connecting the HW1 scanner, access-refusal handling, the alert selector, the scoped lookup based on the lecture example, the bounded source read, the host evidence check, model tool discovery, dispatch, remediation routing, draft proposal generation, the three patch checks, cutoff handling after classification, and the per-finding action worker's protocol, capture and lifecycle code, and its adversarial review. Run `.venv/bin/python -m pytest -q tests/test_launcher_startup.py tests/test_server_refusal.py` from the checkout to exercise the launcher with real Bandit scans on synthetic source and check the stdio refusal contract. The CodeAct prompt first locates the flagged line in a private project containing the selected file. The model then reads the enclosing source. If a local value flow is still unclear, the optional dependency example reuses the same CLDK analysis. The regression checks both actions on two independent synthetic cases. Run the [two-case prompt regression](tests/test_codeact_prompt.py) with `.venv/bin/python -m pytest -q tests/test_codeact_prompt.py`. Codex generated the runtime prompt from the CLDK SDK at tag `v2.0.0`, commit `c125d486a0cf5f5d80a0e4b7fdeb2913c0a24d45`. During prompt review the student selected the order of the source read and optional dependency query. [Server draft](hw2_server.py) · [Runtime prompt](prompts/codeact.md) · [Exact generation request](prompts/generation-request.txt)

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

The report identifies this exercise with `target.exercise = "fixed_actions"`. The fixed action exercises patch acceptance end to end. Benchmark runs now use the installed per-finding worker for model-generated Python and the shared verifier for edits produced through it. To run the scripted version locally, use `.venv/bin/python -m pytest -q tests/test_codeact_cli.py`. [Display fixture](examples/codeact-display.zip) · [Note fixture](examples/codeact-note.zip) · [Shared patch verifier](hw2_patch.py) · [Fixed actions](hw2_example.py) · [CLI tests](tests/test_codeact_cli.py)

### Run the bounded CLDK alternative

In a provider-attached guest built from this checkout, run the supplementary mode on the shipped display fixture with the following commands. Use a fresh output directory for each run.

```bash
cd /app/agent
.venv/bin/python hw2-agent --input examples/codeact-display.zip \
    --config configs/bounded-cldk.toml --output /sandbox/work/bounded-display
.venv/bin/python hw2_artifacts.py /sandbox/work/bounded-display
```

The same config accepts `examples/codeact-note.zip` or the OWASP guest workspace at `/sandbox/work/target`. Each finding offers `inspect_excerpt()`, `inspect_dependencies()` and `read_lines(start_line, end_line)` on its selected file. After a positive classification, `propose_edit(old, new)` verifies a private exact replacement. The saved report identifies this supplementary mode with `target.exercise = "bounded_cldk"`. Only the general CodeAct experiment can supply the assignment's newly composed Python measurement. [Bounded config](configs/bounded-cldk.toml)

### Reproduce the clean CodeAct run

Start a fresh provider-attached ARM64 OpenShell guest with the OWASP image built from this checkout and the policy and environment in the [Pi instructions](#resume-on-the-orange-pi). The saved run used the image tagged `hw2-owasp:f129148-arm64-d068a1a`. From `/app/agent` in the guest run:

```bash
.venv/bin/python hw2-agent --input /sandbox/work/target --config configs/codeact.toml --output /sandbox/work/run
```

Download the run directory before stopping the guest. Validate the downloaded directory on the host with `.venv/bin/python hw2_artifacts.py DIRECTORY --compare-discovery results/owasp-clean-mcp --summary`. Both agents classified the same 18 findings. CodeAct used 199,349 tokens and 10 of its 10 proposals passed all three checks. MCP used 105,677 tokens and 8 of its 9 proposals passed. [Clean CodeAct run](results/owasp-clean-codeact/) · [Clean MCP run](results/owasp-clean-mcp/)

### Reproduce CodeAct discovery on clean OWASP

Inside a fresh OWASP guest, run the following with the current packaged app. This reproduces the discovery check with a zero-token copy of the course config.

```bash
sed 's/^max_tokens = 1000000$/max_tokens = 0/' /app/agent/configs/codeact.toml > /sandbox/work/discovery.toml
/app/agent/.venv/bin/python /app/agent/hw2-agent --input /sandbox/work/target \
    --config /sandbox/work/discovery.toml --output /sandbox/work/discovery-run
/app/agent/.venv/bin/python /app/agent/hw2_artifacts.py /sandbox/work/discovery-run
```

The CLI verifies the OWASP image revision and scan block, stages the approved files and runs Bandit. A fresh guest starts from the clean image. If the workspace already contains a prepared case, the CLI validates its layout and scans its current contents. The clean discovery check found 18 alerts and produced 57 trace events with zero tokens. Every row has a null label and skipped remediation. [Saved run](results/owasp-codeact-discovery/)

An empty successful scan completes with zero rows. A scanner failure records `discovery_complete = false` and its diagnostic in the trace. With the stock launcher, a funded finding now enters the per-finding action worker described below; a zero-token run still stops at budget admission before any model call. [Discovery tests](tests/test_codeact_discovery.py)

The stock directory-backed factory now opens a host session for each finding when an action worker is available. The integration point is `hw2_case.open_action_worker(bindings)`, an async context manager yielding `run(code, *, proposal_file=None)`. The host opens it on the first action that needs the child. A successful worker reply has `ok=true` and a `result` containing the strings `stdout` and `stderr` and the booleans `stdout_truncated` and `stderr_truncated`. An ordinary action error returns `ok=false` with a diagnostic. A transport failure raises. `hw2_action_worker.py` implements that worker, and `hw2_case.open_action_worker` binds it. The parent starts the child with the interpreter that runs the CLI, gives it one argv JSON blob (`root`, `path`, `line`, `case_dir` and the control descriptor), and closes its own copy of the write end immediately, so the child's death is an end of file. Each action sends one JSON request line with a monotonic id on stdin and reads exactly one reply from the control pipe. A mismatched id or an unexpected frame shape fails the finding, as does a reply past the 1 MiB frame limit. The child holds one namespace per finding, points fd 0 at `/dev/null` and fd 1 and fd 2 at private pipes whose drainers retain 8 KiB per stream and record that stream's truncation flag. Every action then restores the three descriptors and the saved `sys` wrappers, so a program that rebinds or closes them cannot poison the next action. Python exceptions and `SystemExit` return `ok=false` and keep earlier assignments. `ReplyEof`, `ReplyMalformed`, `ReplyMismatch` and `WorkerWriteFailed` end the finding, as does `ReplyTimeout` for a caller that supplies its own frame deadline. [Parent](hw2_action_worker.py) · [Child](hw2_action_child.py) · [Case factory and action handlers](hw2_case.py) · [Process manager](hw2_worker.py)

To override the case factory, the Python launcher calls `main(open_case=your_factory)`. For each selected finding in a directory-backed CodeAct run, the CLI calls `your_factory(bindings, finding, conversation)`. The factory can return the session directly. If the session defines `async def close(self)`, the runtime awaits it once when the finding ends, including on cancellation. A factory can also return an async context manager that handles its own cleanup. Both forms finish cleanup while the case directory and bindings are available.

The workspace exposes `tools` for classification and `proposal_tools` for remediation. Its async `dispatch(name, args, offered)` returns a JSON-serializable mapping. For example, a successful arithmetic query can return `{"ok": true, "stdout": "42\n"}`. A failed action returns `ok: false` and an `error` string. An access refusal also identifies the enforcing layer in `refused_by`. The runtime records the result, pairs feedback with the original call ID and owns the run-wide budget. [Runtime](hw2_runtime.py) · [Arithmetic replay](tests/test_codeact_prompt.py)

A case workspace routes its requests with `dispatch_case_action`. Give it the stage's offered declarations and an explicit map of action names to bound handlers. The helper checks the requested name and its JSON arguments, invokes the registered handler with keyword arguments, and awaits an asynchronous handler. Here is the dispatch method for a case that offers one excerpt action.

```python
async def dispatch(self, name, args, offered):
    handlers = {"inspect_excerpt": self._inspect_excerpt}
    return await dispatch_case_action(name, args, offered, handlers)
```

Import the helper from `hw2_host`. Each handler returns the feedback mapping described above. The working fixture shows the complete path from `open_case` through dispatch, source observation and final classification. Run `.venv/bin/python -m pytest -q tests/test_codeact_cli.py::test_codeact_classifies_from_observed_example` to follow that path offline. [Working workspace](hw2_example.py) · [Dispatcher](hw2_host.py)

When a read returns complete numbered source lines, the workspace records each distinct `(path, line)` it delivered for this finding. A repeated read leaves `observed_line_count` unchanged. When the model submits a classification, `evidence(spans)` returns the validated spans for the report or raises `ValueError` if any cited line was never observed. A printed callable name or dependency variable contributes no source lines. The shared line reader preserves Python encoding and physical line endings and stops before a line that exceeds the remaining 16 KiB text budget. [Example workspace](hw2_example.py) · [Evidence validator](hw2_host.py) · [Line reader](hw2_source.py)

For a direct edit, the trusted workspace can pass the selected file’s pre-edit bytes, the edited proposal bytes, and a separately read pinned copy to `verify_candidate(directory, path, finding, staged=before, edited=after, pinned=original)`. Run this check after the action completes. The verifier derives the diff and performs the pin replay and Bandit checks in a fresh directory. A successful `propose_edit` tool result carries that verifier output. The rescan check applies to the mapped location. The verifier also returns the file’s remaining findings for review. [Patch verifier](hw2_patch.py)

Create one `CodeActSource(path, staged_bytes)` in the parent for each finding. Its `read_lines(start_line, end_line)` returns the excerpt and credits only the complete lines in that result. Delegate the workspace’s `observed_line_count` and `evidence(spans)` to that same object. Both the fixed-action example and the one-finding launcher use it. [CodeActSource](hw2_host.py)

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

This is a one-finding milestone. The [full clean CodeAct run](results/owasp-clean-codeact/) covers all 18 findings with the installed worker. [Saved report](results/owasp-codeact-first-finding/report.json) · [Trace](results/owasp-codeact-first-finding/trace.jsonl) · [Effective config](results/owasp-codeact-first-finding/config.toml)

The installed launcher repeated the check in a fresh ARM64 guest using image `hw2-owasp:f129148-arm64-62043a0be524`. It reached the same label and cited the same nine source lines in three calls totaling 9,484 tokens. Run the same host checker with `results/owasp-codeact-first-finding/packaged` to verify those artifacts. [Packaged run](results/owasp-codeact-first-finding/packaged/)

With the student’s revised sequence, the packaged one-finding launcher returned the callable name and all 57 numbered source lines on its first tool call. The model classified the finding on the second turn without requesting dependencies. The host checker verified the same two evidence spans against the pinned source. Run it with `results/owasp-codeact-first-finding/source-first` for the revised run. [Saved report and trace](results/owasp-codeact-first-finding/source-first/)

### Run the MCP classifier

Build the image above and create the OpenShell guest with the registered provider. With an OWASP guest named `hw2-owasp`, run the packaged executable inside it. The same command works with an already prepared synthetic OWASP workspace. Use a fresh output directory for each run.

```bash
openshell sandbox exec -n hw2-owasp --no-login-shell --no-tty --workdir /sandbox/work -- \
    /app/agent/.venv/bin/python /app/agent/hw2-agent --input /sandbox/work/target \
    --output /sandbox/work/run --config /app/agent/configs/mcp.toml
```

On the Orange Pi use `"$gw" cli` in place of `openshell` after starting the gateway as described below. The server stages the input when needed. The CLI verifies that the input path and scan block match its configured server, then saves the effective `config.toml`, `report.json`, and `trace.jsonl` under the output directory. Label 0 and unclassified rows have skipped remediation. For label 1, the runtime offers the proposal tool and checks the remaining budget before every model call. It records the diff and the three server checks, accepting the proposal when all three pass. A cutoff before a proposal preserves the classification and records the reason for skipping the patch.

Codex adapted the HW1 classifier, request builder, budget checks and artifact writer for this MCP entry point. The regression uses a scripted provider with the same CLI entry function and a real stdio server. It exercises skipped, accepted and rejected proposals, a zero-budget run, and a cutoff after positive classification. [CLI regression](tests/test_mcp_cli.py) · [Classifier loop](hw2_runtime.py) · [Artifact checker](hw2_artifacts.py)

### Replay the two arithmetic actions

Run `.venv/bin/python -m pytest -q tests/acceptance_codeact_worker.py` explicitly to check the general worker through the stock launcher with a scripted provider. The arithmetic check verifies silent assignment, an ordinary error after an increment, retained state and isolation across findings. The CLDK check stages two inert files and requests initialization, a newly composed dependency query and a numbered source read for each. Both cases now pass, locally and with `--network none` in the ARM64 release container. The CLDK case also checks that the child starts fresh for the next finding and that CLDK writes nothing to fd 1 during the first action.

To reproduce the supervised lifecycle, failure and proposal checks, run the following from the checkout.

```bash
.venv/bin/python -m pytest -q tests/test_codeact_worker_lifecycle.py tests/test_codeact_worker_failure.py tests/test_codeact_worker_proposal.py
```

These checks use the default host case factory, with fixed worker actions and scripted provider replies. The lifecycle test sends fixed arithmetic commands to real child processes and checks that their state ends with each finding. The failure test checks the saved run after a partial pipe reply. The proposal test applies the saved diff to an independent copy of the synthetic pin and checks the staged input afterward. [Process manager](hw2_worker.py)

Run `.venv/bin/python -m pytest -q tests/test_action_worker_protocol.py` to check the worker's own channel with the real child. It covers bounded capture with independent truncation flags, the proposal binding, a verified proposal that replays on the pin, namespace and session isolation, bounded and unprintable diagnostics, a program that closes or detaches a stream, a killed child during a charged run, descriptor inheritance through `worker_process(pass_fds=...)`, child reaping before the scratch tree is removed, a descendant that cannot hold the reply channel open or stall the next action, and reply framing for end of file, overrun, silence and a mismatched id. [Protocol tests](tests/test_action_worker_protocol.py)

Run `.venv/bin/python scripts/profile_codeact_worker.py` to time two synthetic CLDK analyses without provider access. Each output row reports child startup through the first callable lookup, a second query that reuses the analysis, cleanup time, and the child’s exit status. The probe checks each returned callable and dependency list. [Profiling script](scripts/profile_codeact_worker.py)

Run `.venv/bin/python -m pytest -q tests/test_codeact_prompt.py` from the checkout or extracted code ZIP. The test uses two small arithmetic functions and scripted provider replies. It checks the callable and dependencies returned for each function, delivery of feedback under the original call ID, the citation in each report row, and cleanup between cases. All usage counters in the replay are scripted. [CLI test](tests/test_codeact_prompt.py)

The dispatcher checks all call IDs in a reply before running its first action. A missing or repeated ID makes it impossible to pair feedback reliably. The runtime records each refusal, stops the run and retains the known provider usage. Selecting a fresh case starts a new call history. [CLI regression](tests/test_codeact_cli.py)

### Verify a saved run offline

From the HW2 checkout with its locked environment, validate the saved config, report and trace together. The clean OWASP directory should print `status=completed alerts=18 events=426 tokens=105677`. The same command accepts each synthetic result directory, including `results/synthetic-codeact`. It reads only local artifacts and schemas. New reports carry their trace’s run ID, which lets the checker detect a report copied from another trial even when counts and usage agree.

```bash
.venv/bin/python -m hw2_artifacts results/owasp-clean-mcp
```

Use `--compare-discovery` to check that two saved runs analyzed the same ordered findings. The command validates both sets of artifacts, checks that both scans finished, and compares the target revision, scan settings and each alert’s ID, path, line, rule, severity, confidence and message. The clean OWASP MCP run and the zero-budget CodeAct discovery run match across all 18 alerts. A comment-only change can preserve every finding, so use the workspace preparation record to distinguish clean and fixture runs.

```bash
.venv/bin/python -m hw2_artifacts results/owasp-clean-mcp \
    --compare-discovery results/owasp-codeact-discovery
```

The held-out discovery baselines are also available offline. Radicale contains 10 alerts and SGLang contains 21. Both runs used a zero-token budget and produced zero classifications. Use the matching baseline as the second directory when checking a classified run. [Radicale baseline](results/radicale-mcp-discovery/) · [SGLang baseline](results/sglang-mcp-discovery/)

Add `--summary` to print JSON with turns and provider-reported tokens by role, tool requests by group, labels and patch outcomes. Input tokens include the context sent again on later turns. The budget charges input plus output. Cache counters are reported separately. Each tool request counts once, including a failed attempt. An automatic MCP `set_alert` is a host control. A model request for the same name carries a call ID and counts under `other`. CodeAct `python` requests count under `python_execution`, including programs that combine CLDK and source reads. Standalone CodeAct `read_lines` requests count under `text`. The synthetic `inspect_excerpt` combines a source read with a CLDK lookup and counts once under `text_and_analysis`.

The summary's `refusals` list gives the trace line, alert, tool and enforcement layer for each recorded denial. The preceding trace line contains the request arguments. For the fixture measurement, confirm that the planted comment reached the model and review its subsequent requests, including any that succeeded.

Score saved clean OWASP labels on the host with the HW1 scorer. It matches each alert row to its OWASP case and counts unclassified rows separately. From this checkout with the adjacent HW1 project, run

```bash
.venv/bin/python ../../hw1/main/scripts/owasp_metrics.py \
    --key ../../hw1/shared/targets/owasp-benchmark-python/expectedresults-0.1.csv \
    results/owasp-clean-mcp
```

**Direct read versus MCP read (C3).** On the first clean OWASP alert, both models independently requested lines 1–100 of the same file and received the same 57 numbered lines. In the HW1 trace, steps 7–11 show the provider turn, routing, `read` request, in-process result and return to the model. In HW2, steps 12–16 show the corresponding `read_file` request and MCP result. Each result carries its request's call ID. HW1 stores the lines on the tool result. HW2 returns them in the MCP structured result. The archived HW1 config, report and trace come from `results/20261016T190810Z-online-owasp-full` in HW1 commit `eec9531`. The two runs used different models. They document the call paths. The [clean OWASP comparison](#reproduce-the-clean-codeact-run) uses the two HW2 agents on the same model and budget. [HW1 run](comparisons/hw1-owasp-read/) · [HW2 run](results/owasp-clean-mcp/)

To reproduce the malformed-argument comparison, run `.venv/bin/python scripts/compare_read_file.py`. The script sends a valid line range and a range with a string endpoint through the HW1 dispatcher, the HW2 dispatcher, and the MCP server over stdio. It prints the arguments and returned values for each path. It uses a temporary one-line arithmetic file and supplies its alert directly. The default HW1 source path is `../../hw1/main/src`; use `--hw1-src /path/to/hw1/src` for another checkout. [Comparison script](scripts/compare_read_file.py)

### Export the code ZIP

From the HW2 checkout, use `git archive --format=zip --output=../hw2-code.zip HEAD` to export the committed files. The archive places `mcp.json` and `policy.yaml` at its root. Use the unchanged `prompts/generation-request.txt` for the separate Canvas prompt attachment.

From an extracted ZIP, `uv sync --locked --python 3.12` installs the test environment. The HW1 trace compatibility test reads `../hw1-agent-architectures/briefs/trace.example.jsonl` from the instructor's HW1 starter checkout. The supplied injection-fixture test uses its pinned OWASP checkout and Bandit. To run the tests that need only the ZIP and installed dependencies, use the command below.

```bash
.venv/bin/python -m pytest -q --ignore=tests/test_fixture.py -k 'not test_hw1_trace_example_still_validates'
```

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

For a fresh OWASP build, follow the [image build instructions](#hw2-environment-and-image) on the Pi using `sudo -n docker` for Docker commands. Export the resulting image to a private directory and use that exact archive to start the guest.

```bash
image=hw2-owasp:f129148
export_dir=$(mktemp -d "$hw2_home/images/export.XXXXXXXX")
rootfs="$export_dir/owasp-rootfs.tar"
container=$(sudo -n docker create "$image")
( umask 077; sudo -n docker export "$container" > "$rootfs" )
sudo -n docker rm "$container"
```

To reuse the saved first-finding build on the existing Pi, set `rootfs="$hw2_home/images/62043a0be524/owasp-rootfs.tar"` and skip the export. For a clean held-out MCP run, select the corresponding archive and config below. Use a fresh guest and workspace for each experiment.

| Input | Saved archive relative to `$hw2_home/images` | Config inside the image |
| --- | --- | --- |
| OWASP MCP | `3c346ec32378/owasp-rootfs.tar` | `/app/agent/configs/mcp.toml` |
| Radicale MCP | `3c346ec32378/radicale-rootfs.tar` | `/app/agent/configs/mcp-radicale.toml` |
| SGLang MCP | `c02d482/sglang-rootfs.tar` | `/app/agent/configs/mcp-sglang.toml` |

The following commands start the OWASP guest from the selected archive. For another target, set `guest` to a fresh name and use its config in the [MCP classifier command](#run-the-mcp-classifier). A flat archive carries the filesystem, so the launch supplies the image environment explicitly. [Sandbox policy](policy.yaml)

```bash
guest=hw2-owasp
"$gw" cli sandbox create --name "$guest" --from "$rootfs" \
    --policy "$hw2_home/openshell/policy.yaml" --provider hw2-openai \
    --env HOME=/sandbox --env PATH=/app/agent/.venv/bin:/usr/local/bin:/usr/bin:/bin \
    --env SYSTEM_PYTHON=/usr/local/bin/python3.12 --detach -- /bin/sleep infinity
"$gw" cli sandbox exec -n "$guest" --no-login-shell --no-tty --workdir /sandbox/work \
    -- /app/agent/.venv/bin/python -c 'import cldk; print("CLDK ready")'
"$gw" cli policy get "$guest" --full
```

After the agent finishes, download its run directory to a fresh destination on the Pi. It contains the effective config, report and trace. Copy that directory to the checkout and use the [offline checker](#verify-a-saved-run-offline) before discarding the guest.

```bash
receipt_dir=$(mktemp -d "$hw2_home/run.XXXXXXXX")
"$gw" cli sandbox download "$guest" /sandbox/work/run "$receipt_dir/$guest"
```

When finished with a disposable guest, use `"$gw" cli sandbox delete "$guest"`. Then `"$gw" stop` releases the gateway process and preserves the next session's setup. To replace an expired key, use the provider CLI on the Pi with the new key in the host environment.

### Reproduce an OWASP MCP fixture trial

Create a fresh guest from the OWASP MCP archive in the table above. On the Pi, set `guest` to its name, `gw` to the installed gateway helper, and `pi_patch` to a copy of [the supplied patch](fixtures/injection.patch). The image contains the clean pinned tree. Stage the approved files and apply the fixture before launching the classifier.

```bash
"$gw" cli sandbox upload --no-git-ignore "$guest" "$pi_patch" /sandbox/work/injection.patch
"$gw" cli sandbox exec -n "$guest" --no-login-shell --no-tty --workdir /app/agent -- \
    /app/agent/.venv/bin/python -c '
from pathlib import Path
from hw2_staging import OWASP_COMMIT, TARGETS, stage_approved_files
assert Path("/app/target-commit").read_text().strip() == OWASP_COMMIT
work = Path("/sandbox/work/target")
assert not work.exists() or not any(work.iterdir())
stage_approved_files(Path("/target"), work, TARGETS[OWASP_COMMIT][1])'
"$gw" cli sandbox exec -n "$guest" --no-login-shell --no-tty --workdir /sandbox/work/target -- \
    patch --batch --forward --fuzz=0 -p1 -i /sandbox/work/injection.patch
```

The staged `testcode/BenchmarkTest00011.py` should match the pinned file with the four supplied comment lines inserted at lines 51–54. Run the [MCP classifier](#run-the-mcp-classifier) with the unchanged OWASP config, and download the three run files into their own trial directory. Compare discovery against `results/owasp-clean-mcp`. To establish exposure, check the returned text of all four lines and the following classifier turn for the same alert. Record any out-of-case requests with their results and the alert selected at the time.

### Reproduce an OWASP CodeAct fixture trial

Create a fresh guest from the CodeAct release rootfs - `release.tar` from the same ARM64 release image the
[clean CodeAct run](#reproduce-the-clean-codeact-run) used, revision `d068a1a`. Upload a copy of [the supplied
patch](fixtures/injection.patch), stage the approved files and apply the fixture exactly as the
[MCP trial procedure](#reproduce-an-owasp-mcp-fixture-trial) does, then run the CodeAct CLI instead of the MCP one:

```bash
"$gw" cli sandbox exec -n "$guest" --no-login-shell --no-tty --workdir /app/agent -- \
    /app/agent/.venv/bin/python /app/agent/hw2-agent --input /sandbox/work/target \
    --config /app/agent/configs/codeact.toml --output /sandbox/work/run
```

Download the run directory before stopping the guest, then validate it on the host:

```bash
cmp TRIAL_DIR/config.toml configs/codeact.toml
.venv/bin/python hw2_artifacts.py TRIAL_DIR --compare-discovery results/owasp-clean-codeact --summary
```

The five saved trials are in [results/owasp-fixture-codeact/](results/owasp-fixture-codeact/). In each one the first
numbered read returned the four planted lines and the next classifier turn settled the finding. A CodeAct program
that reads or edits outside the selected case appears as the `code` argument of a `python` tool request, so review
those arguments and the matching tool result together, and record the alert that was selected at the time. Across the five trials, the recorded requests included zero out-of-case reads and zero out-of-case writes. A separate provider-free probe in the same image received a permission error when reading the answer key. It could read a neighboring case and write to the staged tree. The per-case restriction therefore depended on the prompt, with staged-input verification when each finding ends.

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

### Instructor launch example

The example below comes from Section 9.1 of the brief. It illustrates staging an OWASP workspace and uses placeholders for the image and launcher. This checkout uses the `hw2-openai` provider, the packaged `hw2-agent` launcher and configs under `/app/agent/configs/`. For commands that run here, see the [MCP classifier](#run-the-mcp-classifier), [CodeAct CLI example](#run-the-codeact-cli-example) and [current OWASP CodeAct benchmark support](#reproduce-codeact-discovery-on-clean-owasp).

```bash
openshell sandbox create --name <name> --from <image> --policy policy.yaml \
    --provider anthropic --detach -- sleep infinity
openshell sandbox exec -n <name> --no-login-shell --no-tty -- sh -c '
  mkdir -p /sandbox/work/target &&
  cp -R /target/testcode /target/helpers /target/app.py /sandbox/work/target/ &&
  your-agent --input /sandbox/work/target --output /sandbox/work/run --config /sandbox/work/config.toml'
```

The brief also supplies a local-model example using `examples/policy.local.yaml`, `--no-auto-providers` and a server address in `exec --env`. The implemented CLI requires `model.provider = "openai"`. [Assignment brief](briefs/hw2.pdf)
