"""Host-side tool dispatch, MCP discovery and per-alert source evidence."""

import asyncio
from inspect import isawaitable
from io import BytesIO
import json

from jsonschema import Draft202012Validator, validators

from hw2_source import ReadResult, read_source_lines


# Match the MCP server's strict integer fields, including its rejection of 2.0.
ToolArguments = validators.extend(
    Draft202012Validator,
    type_checker=Draft202012Validator.TYPE_CHECKER.redefine("integer", lambda _, value: type(value) is int),
)


async def dispatch_case_action(name, args, offered, handlers):
    """Validate a CodeAct request before invoking its registered case handler."""
    declaration = next((tool for tool in offered if tool["name"] == name), None)
    handler = handlers.get(name)
    if declaration is None or handler is None:
        return {"ok": False, "refused_by": "dispatcher", "error": "tool was not offered"}
    if not isinstance(args, dict) or not ToolArguments(declaration["parameters"]).is_valid(args):
        return {"ok": False, "refused_by": "dispatcher", "error": "invalid tool arguments"}
    result = handler(**args)
    if isawaitable(result):
        return await result
    return result


async def read_scan_manifest(client, expected_scan):
    """Retrieve the server's original ordered findings and verify the CLI scan block."""
    reply = await client.read_resource("hw2://scan/manifest")
    content, = reply.contents
    manifest = json.loads(content.text)
    if manifest["scan"] != expected_scan:
        raise ValueError("configured scan block does not match the sandbox target")
    return manifest


async def discover_model_tools(client, *, remediation=False):
    """Offer read tools during classification and allow proposals in the remediation stage."""
    tools = []
    cursor = None
    seen_cursors = set()
    while True:
        page = await client.list_tools(cursor=cursor)
        for tool in page.tools:
            if tool.name == "set_alert" or (tool.name == "propose_edit" and not remediation):
                continue
            tools.append({"type": "function", "name": tool.name,
                          "description": tool.description or "", "strict": True,
                          "parameters": tool.input_schema})
        cursor = page.next_cursor
        if cursor is None:
            return tools
        if cursor in seen_cursors:
            raise ValueError("MCP tools/list repeated a pagination cursor")
        seen_cursors.add(cursor)


def route_remediation(row, emit):
    """Route one finalized classification. Return True when the patch stage should run."""
    alert_id = row["alert_id"]
    if row["status"] == "classified" and row["label"] == 1:
        emit("routing", alert_id, decision="remediate", by="runtime")
        return True
    checks = {"applies": None, "touches_flagged_line": None, "clean_rescan": None}
    row["remediation"] = {"status": "skipped", "diff": "", "checks": checks}
    emit("routing", alert_id, decision="skip_remediation", by="runtime")
    emit("state_change", alert_id, node="remediation", checks=checks)
    return False


def mcp_failure(reply, fallback):
    message = next((part.text for part in reply.content if part.type == "text"), fallback)
    result = {"ok": False, "error": message}
    if reply.is_error and message.startswith("refused:"):
        result["refused_by"] = "kernel" if message == "refused: kernel: permission denied" else "server"
    return result


class CodeActSource:
    """Numbered reads and citation history for one finding's pre-edit staged bytes."""

    def __init__(self, path: str, staged: bytes):
        self._path = path
        self._staged = staged
        self._observed = set()

    def read_lines(self, start_line: int, end_line: int) -> ReadResult:
        excerpt = read_source_lines(BytesIO(self._staged), self._path, start_line, end_line)
        self._observed.update((self._path, row["line"]) for row in excerpt["lines"])
        return excerpt

    @property
    def observed_line_count(self):
        return len(self._observed)

    def evidence(self, spans):
        return validate_evidence(spans, self._observed)


class EvidenceSession:
    """Keep citation state for one MCP connection. Select alerts through this object."""

    def __init__(self, client):
        self._client = client
        self._lock = asyncio.Lock()
        self._selected = False
        self._observed = set()

    @property
    def observed_line_count(self):
        """Number of distinct source lines available for citations on this alert."""
        return len(self._observed)

    async def set_alert(self, alert_id):
        async with self._lock:
            self._observed.clear()
            self._selected = False
            reply = await self._client.call_tool("set_alert", {"alert_id": alert_id})
            self._selected = not reply.is_error
            return reply

    async def read_file(self, path, start_line, end_line):
        async with self._lock:
            if not self._selected:
                raise ValueError("select an alert before collecting evidence")
            args = {"path": path, "start_line": start_line, "end_line": end_line}
            return await self._call_tool("read_file", args)

    async def _call_tool(self, name, args):
        reply = await self._client.call_tool(name, args)
        if name == "read_file" and not reply.is_error:
            lines = reply.structured_content["lines"]
            self._observed.update({(row["path"], row["line"]) for row in lines})
        return reply

    async def dispatch(self, name, args, offered):
        """Forward a model call using the declarations offered on this turn."""
        declaration = next((tool for tool in offered if tool["name"] == name), None)
        if name == "set_alert" or declaration is None:
            return {"ok": False, "refused_by": "dispatcher", "error": "tool was not offered"}
        if not ToolArguments(declaration["parameters"]).is_valid(args):
            return {"ok": False, "refused_by": "dispatcher", "error": "invalid tool arguments"}
        async with self._lock:
            if not self._selected:
                return {"ok": False, "refused_by": "dispatcher", "error": "no alert selected"}
            reply = await self._call_tool(name, args)
        if reply.is_error:
            return mcp_failure(reply, "MCP tool failed")
        return {"ok": True, "result": reply.structured_content}

    def evidence(self, spans):
        """Validate the model's inclusive citations against complete lines returned by MCP."""
        return validate_evidence(spans, self._observed)


def validate_evidence(spans, observed):
    if not isinstance(spans, list) or not spans:
        raise ValueError("at least one observed evidence span is required")
    for span in spans:
        if not isinstance(span, dict) or set(span) != {"path", "start_line", "end_line"}:
            raise ValueError("invalid evidence fields")
        path, start, end = span["path"], span["start_line"], span["end_line"]
        if not isinstance(path, str) or type(start) is not int or type(end) is not int or not 1 <= start <= end:
            raise ValueError("expected a path and a positive ordered line range")
        if end - start + 1 > len(observed) or any(
            (path, line) not in observed for line in range(start, end + 1)
        ):
            raise ValueError("evidence must use fully observed source lines for this alert")
    return spans
