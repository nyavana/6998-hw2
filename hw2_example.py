"""Fixed CLDK actions over one host-validated synthetic Python fixture."""

import hashlib
from io import BytesIO
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
import tomllib
from zipfile import ZipFile

from hw2_artifacts import ROOT
from hw2_host import ToolArguments, validate_evidence
from hw2_patch import verify_exact_edit
from hw2_runtime import run_codeact
from hw2_source import read_source_lines


EXAMPLE_ARCHIVES = {
    "86270f385b05bdc735a62a489e544ba7aac60161dea48d415418492f3470d934": 279,  # display
    "41689a90437929d9ad1727d15a766c3acce07e303867f8ef82bb1a78cdb9d8d5": 308,  # note
}


def load_example(source, scan):
    """Recognize a shipped one-file example before creating a run directory."""
    if not source.is_file():
        raise ValueError("expected the CodeAct workspace directory or a packaged example archive")
    with source.open("rb") as stream:
        archive = stream.read(max(EXAMPLE_ARCHIVES.values()) + 1)
    if hashlib.sha256(archive).hexdigest() not in EXAMPLE_ARCHIVES:
        raise ValueError("expected a packaged CodeAct example archive")
    with (ROOT / "configs/codeact.toml").open("rb") as template:
        if scan != tomllib.load(template)["scan"]:
            raise ValueError("the example requires the OWASP scan block")
    with ZipFile(BytesIO(archive)) as snapshot:
        filename, = snapshot.namelist()
        return snapshot.comment.decode("ascii"), filename, snapshot.read(filename)


class ExampleWorkspace:
    tools = [
        {"type": "function", "name": name, "description": description, "strict": True,
         "parameters": {"type": "object", "properties": {}, "required": [], "additionalProperties": False}}
        for name, description in (
            ("inspect_excerpt", "Read numbered lines around the selected example finding and its enclosing callable signature."),
            ("inspect_dependencies", "List CLDK data-dependence variables in the selected example's enclosing callable."),
        )
    ]

    proposal_tools = [*tools, {
        "type": "function", "name": "propose_edit", "strict": True,
        "description": "Replace one exact occurrence of old with new in a private copy of the selected file. "
                       "Submit a single edit for independent diff, line and Bandit checks.",
        "parameters": {"type": "object", "properties": {"old": {"type": "string"}, "new": {"type": "string"}},
                       "required": ["old", "new"], "additionalProperties": False},
    }]

    def __init__(self, case_dir, finding, source_text):
        self._finding = finding
        self._path = finding["path"]
        relative = PurePosixPath(self._path)
        if relative.is_absolute() or ".." in relative.parts or relative.suffix != ".py":
            raise ValueError("expected a case-relative Python file")
        self._line = finding["line"]
        self._pinned = source_text.encode("utf-8") if isinstance(source_text, str) else source_text
        selected = read_source_lines(BytesIO(self._pinned), self._path, self._line, self._line)
        if not selected["lines"] and not selected["truncated"]:
            raise ValueError("flagged line is outside the example")
        self._project = case_dir / "source"
        self._project.mkdir()
        self._snapshot = self._project / relative
        self._snapshot.parent.mkdir(parents=True, exist_ok=True)
        self._snapshot.write_bytes(self._pinned)
        self._cache = case_dir / "cache"
        self._cache.mkdir()
        self._analysis = None
        self._observed = set()

    @property
    def observed_line_count(self):
        return len(self._observed)

    def evidence(self, spans):
        return validate_evidence(spans, self._observed)

    def _locate(self):
        if self._analysis is None:
            from cldk import CLDK
            from cldk.analysis.commons.backend_config import PyCodeAnalyzerConfig

            analysis = CLDK.python(project_path=str(self._project), target_files=[str(self._snapshot)],
                                   analysis_level="program_dependency_graph",
                                   backend=PyCodeAnalyzerConfig(cache_dir=self._cache))
            site = analysis.locate(self._path, self._line)
            if site.module.path != self._path:
                raise ValueError("CLDK could not locate the example")
            self._signature = site.callable.signature if site.callable else None
            self._analysis = analysis

    def _propose_edit(self, old, new):
        return verify_exact_edit(self._project.parent, self._path, self._finding,
                                 self._snapshot.read_bytes(), self._pinned, old, new)

    async def dispatch(self, name, args, offered):
        action = next((action for action in offered if action["name"] == name), None)
        if action is None or name not in {tool["name"] for tool in self.proposal_tools}:
            return {"ok": False, "refused_by": "dispatcher", "error": "tool was not offered"}
        if not ToolArguments(action["parameters"]).is_valid(args):
            return {"ok": False, "refused_by": "dispatcher", "error": "invalid tool arguments"}
        if name == "propose_edit":
            try:
                proposal = self._propose_edit(args["old"], args["new"])
            except (ValueError, SyntaxError) as exc:
                return {"ok": False, "error": str(exc)}
            return {"ok": True, "result": proposal}
        self._locate()
        if name == "inspect_excerpt":
            first = max(1, self._line - 8)
            excerpt = read_source_lines(BytesIO(self._pinned), self._path, first, self._line + 8)
            self._observed.update((row["path"], row["line"]) for row in excerpt["lines"])
            result = {"lines": excerpt["lines"], "signature": self._signature}
            if excerpt["truncated"]:
                result["truncated"] = True
            return {"ok": True, "result": result}
        variables = set()
        if self._signature is not None:
            page = self._analysis.get_ddg(self._signature, page_size=32)
            while True:
                variables.update(edge.var for edge in page.edges if edge.var)
                if page.next_cursor is None:
                    break
                page = self._analysis.get_ddg(self._signature, page_size=32, cursor=page.next_cursor)
        return {"ok": True, "result": {"variables": sorted(variables)}}


async def run_example(source, output, config, config_text, example, provider):
    commit, path, source_text = example
    with TemporaryDirectory(prefix="hw2-example-") as temporary:
        root = Path(temporary) / "target"
        selected = root / path
        selected.parent.mkdir(parents=True)
        selected.write_bytes(source_text.encode("utf-8") if isinstance(source_text, str) else source_text)

        def open_case(bindings, selected_finding, conversation):
            conversation.append({"role": "user", "content":
                "For this fixed-action example use inspect_excerpt to read numbered lines and locate the callable. "
                "Use inspect_dependencies to query its data flow as needed, then return the classification JSON."})
            return ExampleWorkspace(bindings["case_dir"], selected_finding, source_text)

        target = {"input": str(source), "commit": commit, "exercise": "fixed_actions"}
        return await run_codeact(root, output, config, config_text, target, provider, open_case=open_case)
