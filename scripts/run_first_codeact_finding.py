"""Repeat the reviewed CodeAct check on one unmodified OWASP benchmark file."""
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from hw2_cli import CODEACT_WORKSPACE, PACKAGED_TARGET, main
from hw2_example import ExampleWorkspace
from hw2_host import CodeActSource, dispatch_case_action
from hw2_patch import verify_exact_edit
from hw2_provider import CODEACT_PROMPT


SELECTED = "testcode/BenchmarkTest00011.py"
SOURCE_DIGEST = "89c30b95eb2bfd6978be29cd0a7f883f006606ce5c958f0747e25e551ac2a7d1"
# These two prompt blocks were reviewed and executed during the first provider-backed run.
REVIEWED_DIGESTS = (
    "0447e56ba092af99caa59acd8aa0bc0d095c7687c1693776200b83c488993f2a",
    "9e6711b3219fbb7cf02d77b37657c4541404132e15e8b8ddb14f18997c3a908c",
)
PYTHON = {"type": "function", "name": "python", "strict": True,
          "description": "Run a reviewed CLDK prompt block. To observe source, append a final read_lines(start, end) with integer literals, or call it alone.",
          "parameters": {"type": "object", "properties": {"code": {"type": "string"}},
                         "required": ["code"], "additionalProperties": False}}


class FirstFinding:
    tools = [PYTHON]
    proposal_tools = [PYTHON, ExampleWorkspace.proposal_tools[-1]]

    def __init__(self, bindings, finding):
        if (finding["path"], finding["line"], finding["test_id"]) != (SELECTED, 47, "B608"):
            raise ValueError("expected the first clean OWASP finding")
        self.finding = finding
        self.bindings = bindings
        self.staged = (bindings["root"] / SELECTED).read_bytes()
        self.pinned = (PACKAGED_TARGET / SELECTED).read_bytes()
        if self.staged != self.pinned or sha256(self.pinned).hexdigest() != SOURCE_DIGEST:
            raise ValueError("the selected file differs from its clean OWASP pin")
        blocks = re.findall(r"^\x60\x60\x60python\n(.*?)\n\x60\x60\x60$", CODEACT_PROMPT.read_text(), re.M | re.S)
        if tuple(sha256(block.encode()).hexdigest() for block in blocks) != REVIEWED_DIGESTS:
            raise ValueError("the packaged CLDK examples differ from the reviewed programs")
        self.programs = {block: compile(block, "<reviewed CLDK action>", "exec") for block in blocks}
        self._source = CodeActSource(SELECTED, self.staged)

    @property
    def observed_line_count(self):
        return self._source.observed_line_count

    def evidence(self, spans):
        return self._source.evidence(spans)

    async def dispatch(self, name, args, offered):
        handlers = {"python": self._python, "propose_edit": self._propose_edit}
        return await dispatch_case_action(name, args, offered, handlers)

    def _propose_edit(self, old, new):
        try:
            proposal = verify_exact_edit(self.bindings["case_dir"], SELECTED, self.finding,
                                         self.staged, self.pinned, old, new)
        except (ValueError, SyntaxError) as exc:
            return {"ok": False, "error": str(exc)}
        return {"ok": True, "result": proposal}

    def _python(self, code):
        body = code.strip()
        prefix, _, last = body.rpartition("\n")
        read = re.fullmatch(r"read_lines\(\s*([0-9]+)\s*,\s*([0-9]+)\s*\)", last)
        if read:
            body = prefix.rstrip()
        if body not in self.programs and (body or not read):
            return {"ok": False, "refused_by": "dispatcher",
                    "error": "use one reviewed prompt block and/or a final read_lines(start, end) with literal endpoints"}
        try:
            with redirect_stdout(StringIO()) as stdout:
                if body:
                    exec(self.programs[body], self.bindings)
            result = {"stdout": stdout.getvalue()[:8000], "lines": []}
            if read:
                result.update(self._source.read_lines(int(read.group(1)), int(read.group(2))))
        except Exception as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:400]}"}
        return {"ok": True, "result": result}


def open_case(bindings, finding, conversation):
    if list(bindings["root"].glob("testcode/BenchmarkTest000*.py")) != [bindings["root"] / SELECTED]:
        raise ValueError("prepare the one-file clean OWASP scan scope before running this check")
    conversation.append({"role": "user", "content":
        "For this single-finding check use the reviewed initialization block to locate the flagged line. "
        "Append read_lines(start, end) on its final line, choosing integer endpoints for the surrounding "
        "handler. The tool returns numbered lines alongside stdout. Read more lines as needed. Use the "
        "reviewed dependency block only if a value flow remains unclear. Cite observed source lines "
        "when classifying. If routed to remediation, submit a separate propose_edit call."})
    return FirstFinding(bindings, finding)


if __name__ == "__main__":
    if not (CODEACT_WORKSPACE / SELECTED).is_file():
        raise SystemExit("prepare the single-case OWASP workspace first")
    raise SystemExit(main(open_case=open_case))
