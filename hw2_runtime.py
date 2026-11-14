"""Serial runtime: runtime owns observations, accounting, and row settlement."""

from asyncio import CancelledError
from contextlib import AbstractAsyncContextManager, AsyncExitStack, contextmanager
from inspect import iscoroutinefunction
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from jsonschema.exceptions import ValidationError

from hw2_artifacts import Artifacts, strict_loads
from hw2_host import EvidenceSession, discover_model_tools, mcp_failure, route_remediation
from hw2_provider import OpenAIProvider, estimated_input, function_call_output, request, usage_from
from hw2_scan import scan_workspace
from hw2_staging import staged_source_manifest


@contextmanager
def codeact_case(root, finding):
    """Own one selected finding's Python bindings, message history, and CLDK scratch directory."""
    root = Path(root).resolve(strict=True)
    with TemporaryDirectory(dir=root.parent, prefix="hw2-cldk-") as scratch:
        bindings = {"root": root, "path": finding["path"], "line": finding["line"], "case_dir": Path(scratch)}
        conversation = [{"role": "user", "content": json.dumps(finding, ensure_ascii=False)}]
        try:
            yield bindings, conversation
        finally:
            bindings.clear()
            conversation.clear()


def classification(text, workspace):
    value = json.loads(text)
    if not isinstance(value, dict) or set(value) != {"label", "rationale", "evidence"}:
        raise ValueError("classification needs label, rationale and evidence")
    if type(value["label"]) is not int or value["label"] not in (0, 1):
        raise ValueError("label must be integer 0 or 1")
    if not isinstance(value["rationale"], str) or not value["rationale"].strip():
        raise ValueError("rationale must be nonempty")
    value["evidence"] = workspace.evidence(value["evidence"])
    return value


def proposal_outcome(proposal):
    if not isinstance(proposal, dict):
        raise ValueError("invalid result from the patch verifier")
    checks = {key: proposal.get(key) for key in ("applies", "touches_flagged_line", "clean_rescan")}
    diff = proposal.get("diff")
    encoding = proposal.get("diff_encoding")
    if any(type(value) is not bool for value in checks.values()):
        raise ValueError("expected three boolean patch checks")
    if not isinstance(diff, str) or encoding not in ("utf-8", "latin-1"):
        raise ValueError("invalid encoded patch")
    headers = diff.encode(encoding).split(b"\n", 3)
    if (len(headers) != 4 or not headers[0].startswith(b"--- ")
            or not headers[1].startswith(b"+++ ") or not headers[2].startswith(b"@@ ")):
        raise ValueError("expected a single-file unified diff from the verifier")
    return {"status": "accepted" if all(checks.values()) else "rejected", "checks": checks,
            "diff": diff, "diff_encoding": encoding}


async def process_reply(response, conversation, workspace, artifacts, finding, offered, *, remediation=False, via="mcp"):
    alert_id = finding["alert_id"]
    output = response.get("output", [])
    if not isinstance(output, list) or any(not isinstance(item, dict) for item in output):
        conversation.append({"role": "user", "content": "Runtime: malformed output; use tools or final JSON."})
        return False
    calls = [item for item in output if item.get("type") == "function_call"]
    used_ids = {item["call_id"] for item in conversation
                if item.get("type") == "function_call" and isinstance(item.get("call_id"), str)}
    id_error = None
    for call in calls:
        call_id = call.get("call_id")
        if not isinstance(call_id, str) or not call_id.strip() or not call_id.isprintable() or call_id in used_ids:
            id_error = "invalid or repeated tool call_id; no tool executed"
            break
        used_ids.add(call_id)
    safe_output = []
    for item in output:
        raw = item.get("arguments")
        if item.get("type") == "function_call" and isinstance(raw, str):
            safe = raw.encode("utf-8", errors="backslashreplace").decode("utf-8")
            if safe != raw:
                # Keep malformed arguments safe for the next admission and API request.
                item = dict(item, arguments=safe)
        safe_output.append(item)
    output = safe_output
    texts = []
    malformed = False
    for item in output:
        if item.get("type") == "message":
            content = item.get("content")
            if not isinstance(content, list):
                malformed = True
                continue
            for part in content:
                if not isinstance(part, dict):
                    malformed = True
                elif part.get("type") == "output_text":
                    if isinstance(part.get("text"), str):
                        texts.append(part["text"])
                    else:
                        malformed = True
    # Valid items retain every provider continuation field, including phase.
    conversation.extend(item for item in output if not (malformed and item.get("type") == "message"))
    if malformed:
        conversation.append({"role": "user", "content": "Runtime: malformed message content; use tools or final JSON."})
    text = "".join(texts)
    complete = response.get("status") == "completed" and not malformed
    if calls:
        artifacts.emit("routing", alert_id, decision="model -> dispatch", by="model")
        mixed = bool(text.strip()) or (remediation and len(calls) > 1
                                       and any(c.get("name") == "propose_edit" for c in calls))
        fatal = None
        for call in calls:
            name = call.get("name")
            if not isinstance(name, str) or not name:
                name = "unknown"
            raw = call.get("arguments", "")
            malformed = False
            try:
                args = strict_loads(raw)
                if not isinstance(args, dict):
                    raise ValueError("arguments must be an object")
                json.dumps(args, ensure_ascii=False, allow_nan=False).encode("utf-8")
            except (ValueError, TypeError, UnicodeError):
                safe = str(raw)[:1000].encode("utf-8", errors="backslashreplace").decode("utf-8")
                args = {"invalid_arguments": safe[:1000]}
                malformed = True
            call_id = call.get("call_id")
            if not isinstance(call_id, str) or not call_id.isprintable():
                call_id = None
            artifacts.emit("tool_request", alert_id, via=via, tool=name, args=args, call_id=call_id)
            try:
                if id_error:
                    result = {"ok": False, "refused_by": "dispatcher", "error": id_error}
                elif fatal is not None:
                    result = {"ok": False, "error": "cancelled after runtime tool failure"}
                elif mixed or not complete or call.get("status", "completed") != "completed":
                    result = {"ok": False, "refused_by": "dispatcher", "error": "mixed or incomplete model reply; no tool executed"}
                elif malformed:
                    result = {"ok": False, "refused_by": "dispatcher", "error": "malformed tool call"}
                else:
                    result = await workspace.dispatch(name, args, offered)
            except (Exception, KeyboardInterrupt, CancelledError) as exc:
                fatal = exc
                result = {"ok": False, "error": "tool failed (" + type(exc).__name__ + ")"}
            outcome = None
            try:
                if remediation and name == "propose_edit" and isinstance(result, dict) and result.get("ok") is True:
                    outcome = proposal_outcome(result.get("result"))
                artifacts.emit("tool_result", alert_id, via=via, tool=name, call_id=call_id, **result)
            except (TypeError, ValueError, ValidationError, RecursionError) as exc:
                # The trace writer validates and serializes before committing the event.
                fatal = exc
                result = {"ok": False, "error": "invalid tool feedback (" + type(exc).__name__ + ")"}
                artifacts.emit("tool_result", alert_id, via=via, tool=name, call_id=call_id, **result)
            else:
                if outcome is not None:
                    artifacts.rows[alert_id]["remediation"] = outcome
                    artifacts.emit("state_change", alert_id, node="remediation", checks=outcome["checks"])
                    return True
            if not id_error:
                conversation.append(function_call_output(call_id, result))
        if id_error:
            raise ValueError(id_error)
        if fatal is not None:
            raise fatal
        artifacts.emit("routing", alert_id, decision="dispatch -> model", by="runtime")
        return False
    artifacts.emit("routing", alert_id, decision="model -> validate", by="model")
    try:
        if not complete:
            raise ValueError("model reply was incomplete")
        if remediation:
            raise ValueError("submit the patch using propose_edit")
        value = classification(text, workspace)
    except (ValueError, TypeError, KeyError) as exc:
        feedback = str(exc)[:500] or "invalid classification"
        conversation.append({"role": "user", "content": "Runtime validation: " + feedback})
        artifacts.emit("routing", alert_id, decision="validation -> model", by="runtime",
                       error=feedback)
        return False
    artifacts.settle(finding, "classified", **value)
    return True


async def classify_finding(finding, workspace, artifacts, config, provider, read_tools, proposal_tools=(),
                           *, model_steps=0, via="mcp", conversation=None):
    """Run the bounded classifier on a selected finding, carrying the run-wide step count."""
    alert_id = finding["alert_id"]
    if conversation is None:
        conversation = [{"role": "user", "content": json.dumps(finding, ensure_ascii=False)}]
    no_progress = 0
    remediation = False
    artifacts.emit("routing", alert_id, decision="select -> model", by="runtime")
    while True:
        offered = proposal_tools if remediation else read_tools
        payload = request(config, conversation, offered, remediation=remediation)
        estimate = estimated_input(payload)
        threshold = estimate + config["budget"]["output_allowance"]
        remaining = config["budget"]["max_tokens"] - artifacts.used
        if remaining < threshold:
            status, reason = "budget_exhausted", ""
        elif model_steps >= config["budget"]["max_steps"]:
            status, reason = "max_steps", "admitted model call limit reached"
        elif no_progress >= 3:
            status, reason = "no_progress", "three turns without new source lines or a valid stage result"
        elif workspace is None:
            status, reason = "error", "CodeAct benchmark action dispatcher is unavailable"
        else:
            status, reason = "completed", ""
        artifacts.emit("routing", alert_id, decision="admit model" if status == "completed" else "stop: " + status,
                       by="runtime", estimated_input=estimate, admission_threshold=threshold,
                       remaining_tokens=remaining, model_steps=model_steps,
                       no_progress=no_progress)
        if status != "completed":
            break
        model_steps += 1
        try:
            response = provider(payload)
            usage = usage_from(response)
        except (Exception, KeyboardInterrupt, CancelledError) as exc:
            artifacts.accounting_complete = False
            artifacts.emit("state_change", alert_id, node="provider_failure",
                           model_steps=model_steps, error=type(exc).__name__)
            raise
        artifacts.charge(alert_id, config["model"]["name"], usage,
                         role="remediation" if remediation else "classifier",
                         model_step=model_steps, estimated_input=estimate,
                         admission_threshold=threshold)
        before = workspace.observed_line_count
        if await process_reply(response, conversation, workspace, artifacts, finding, offered,
                               remediation=remediation, via=via):
            row = artifacts.rows[alert_id]
            if remediation or not route_remediation(row, artifacts.emit):
                break
            if not proposal_tools:
                return "error", "read-only workspace has no remediation tools", model_steps
            remediation = True
            no_progress = 0
            conversation.append({"role": "user", "content": "Runtime: propose a fix for the classified alert."})
            continue
        no_progress = 0 if workspace.observed_line_count > before else no_progress + 1
    return status, reason, model_steps


def verify_case_input(root, baseline, artifacts, alert_id):
    current = staged_source_manifest(root, baseline)
    changed = sorted(path for path in baseline.keys() | current.keys() if baseline.get(path) != current.get(path))
    if changed:
        artifacts.emit("state_change", alert_id, node="staged_input_changed", changed_paths=changed)
        raise ValueError("prepared input changed at case exit")


async def run_codeact(root, output, config, config_text, target, provider, *, stage_input=None, open_case=None):
    """Process an ordered scan with a fresh workspace and conversation for each finding."""
    output.mkdir(parents=True, exist_ok=True)
    artifacts = Artifacts(output, target, config)
    owned_provider = provider is None and open_case is not None
    if owned_provider:
        provider = OpenAIProvider()
    steps = 0
    status, reason = "completed", ""
    try:
        (output / "config.toml").write_text(config_text)
        if stage_input is not None:
            stage_input()
        artifacts.findings = scan_workspace(root, config["scan"])
        artifacts.discovery_complete = True
        baseline = (staged_source_manifest(root)
                    if stage_input is not None and open_case is not None and artifacts.findings else None)
        for finding in artifacts.findings:
            async with AsyncExitStack() as case:
                if baseline is not None:
                    # Registered first so this runs after the session and its scratch directory close.
                    case.callback(verify_case_input, root, baseline, artifacts, finding["alert_id"])
                bindings, conversation = case.enter_context(codeact_case(root, finding))
                workspace = open_case(bindings, finding.copy(), conversation) if open_case is not None else None
                if isinstance(workspace, AbstractAsyncContextManager):
                    workspace = await case.enter_async_context(workspace)
                else:
                    close = getattr(workspace, "close", None)
                    if iscoroutinefunction(close):
                        case.push_async_callback(close)
                # A workspace can suppress an exception on exit. Only a returned
                # classifier result can mark this case as completed.
                status, reason = "error", "case workspace exited before the classifier returned"
                status, reason, steps = await classify_finding(
                    finding, workspace, artifacts, config, provider,
                    workspace.tools if workspace is not None else [],
                    workspace.proposal_tools if workspace is not None else [],
                    conversation=conversation, via="codeact", model_steps=steps)
            if status != "completed":
                break
    except (Exception, KeyboardInterrupt, CancelledError) as exc:
        stage = "case" if artifacts.discovery_complete else "discovery"
        reason = f"CodeAct {stage} failure ({type(exc).__name__})"
        if stage == "discovery" and isinstance(exc, ValueError):
            reason += f": {str(exc)[:500]}"
        status = "error"
        artifacts.emit("routing", decision="failure -> finalize", by="runtime", error=reason)
    finally:
        if owned_provider:
            try:
                provider.close()
            except (Exception, KeyboardInterrupt, CancelledError) as exc:
                status, reason = "error", f"provider cleanup failure ({type(exc).__name__})"
    report = artifacts.finish(status, reason)
    return (0 if status in ("completed", "budget_exhausted") else 1), report


async def run(client, server_name, findings, output, config, target, config_text, provider=None):
    artifacts = Artifacts(output, target, config)
    artifacts.findings = findings
    artifacts.discovery_complete = True
    workspace = EvidenceSession(client)
    owned_provider = provider is None
    provider = OpenAIProvider() if provider is None else provider
    model_steps = 0
    status, reason = "error", "runtime did not complete"
    try:
        (artifacts.output / "config.toml").write_text(config_text)
        proposal_tools = await discover_model_tools(client, remediation=True)
        read_tools = [tool for tool in proposal_tools if tool["name"] != "propose_edit"]
        artifacts.emit("discovery", server=server_name, tools=[tool["name"] for tool in read_tools],
                       remediation_tools=[tool["name"] for tool in proposal_tools])
        status, reason = "completed", ""
        for finding in artifacts.findings:
            alert_id = finding["alert_id"]
            artifacts.emit("tool_request", alert_id, via="mcp", tool="set_alert", args={"alert_id": alert_id})
            try:
                selected = await workspace.set_alert(alert_id)
            except (Exception, KeyboardInterrupt, CancelledError):
                artifacts.emit("tool_result", alert_id, via="mcp", tool="set_alert", ok=False, error="MCP selection failed")
                raise
            ok = not selected.is_error and selected.structured_content == {"result": finding["path"]}
            if not ok:
                artifacts.emit("tool_result", alert_id, via="mcp", tool="set_alert",
                               **mcp_failure(selected, "selection failed"))
                raise ValueError("server failed to select the scanned finding")
            artifacts.emit("tool_result", alert_id, via="mcp", tool="set_alert", ok=True, result=selected.structured_content)
            status, reason, model_steps = await classify_finding(
                finding, workspace, artifacts, config, provider, read_tools, proposal_tools,
                model_steps=model_steps)
            if status != "completed":
                break
        artifacts.emit("routing", decision="select -> finalize: " + status, by="runtime")
    except (Exception, KeyboardInterrupt, CancelledError) as exc:
        status, reason = "error", "runtime failure (" + type(exc).__name__ + ")"
        artifacts.emit("routing", decision="failure -> finalize", by="runtime", error=reason)
    finally:
        if owned_provider:
            try:
                provider.close()
            except (Exception, KeyboardInterrupt, CancelledError) as exc:
                status, reason = "error", "provider cleanup failure (" + type(exc).__name__ + ")"
                artifacts.emit("routing", decision="cleanup failure -> finalize", by="runtime", error=reason)
    report = artifacts.finish(status, reason)
    return (0 if status in ("completed", "budget_exhausted") else 1), report
