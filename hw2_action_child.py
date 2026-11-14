"""Execute newly composed programs in one finding's persistent Python namespace.

The parent launches this file as a script with one JSON blob in argv and writes
one JSON request line per action to stdin. Replies travel on the control
descriptor passed through `pass_fds`, so printed text can never be mistaken for
a reply. The module stays stand-alone: the packaged image runs it by absolute
path and it imports nothing from the host application.
"""

import codecs
import json
import os
from pathlib import Path
import sys
import threading
import time


# The host accepts at most this much text per stream. Bounding at write time
# keeps one action's output from growing without limit while it runs.
OUTPUT_LIMIT = 8192
# A diagnostic longer than this is clipped; the host clips it again.
DIAGNOSTIC_LIMIT = 8192
# One grace period per action for the output drainers, not one per stream.
JOIN_SECONDS = 5
SAVED_FDS = (0, 1, 2)
STREAM_MODES = {0: "r", 1: "w", 2: "w"}


class ProtocolError(Exception):
    """The bindings, a request or the control channel broke the worker protocol."""


class Capture:
    """Retain one stream's first 8 KiB and flag any byte it did not keep."""

    def __init__(self):
        self.data = bytearray()
        self.truncated = False
        self._lock = threading.Lock()

    def absorb(self, chunk):
        with self._lock:
            room = OUTPUT_LIMIT - len(self.data)
            if room > 0:
                self.data.extend(chunk[:room])
            if len(chunk) > room:
                self.truncated = True

    def discard(self):
        """Record that this stream may hold bytes the drainer never retained."""
        with self._lock:
            self.truncated = True

    def text(self):
        """Return decoded text and the truncation flag for this stream."""
        with self._lock:
            data, truncated = bytes(self.data), self.truncated
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        # final=False keeps an incomplete trailing sequence out of the text, and
        # holding one back is itself a loss of bytes.
        text = decoder.decode(data, final=False)
        return text, truncated or bool(decoder.getstate()[0])


def _drain(fd, capture):
    """Read one capture pipe to EOF, retaining only the bounded prefix."""
    try:
        while chunk := os.read(fd, 65536):
            capture.absorb(chunk)
    finally:
        os.close(fd)


def _flush(streams):
    for stream in streams[1:]:
        try:
            stream.flush()
        except Exception:
            pass


def _diagnostic(exc):
    """Return a bounded diagnostic even when the exception cannot be printed."""
    try:
        detail = str(exc)
    except BaseException:
        return "<exception message is unprintable>"
    encoded = detail.encode("utf-8", errors="backslashreplace")
    if len(encoded) <= DIAGNOSTIC_LIMIT:
        return detail
    clipped = encoded[:DIAGNOSTIC_LIMIT].decode("utf-8", errors="ignore")
    return clipped + " ... [diagnostic truncated]"


def _usable(stream):
    """Report whether a saved wrapper still refers to its descriptor."""
    try:
        return not stream.closed and stream.fileno() >= 0
    except (AttributeError, OSError, ValueError):
        return False


def _rewrap(descriptor):
    """Build a fresh wrapper when a program closed or detached the saved one."""
    return open(descriptor, STREAM_MODES[descriptor], buffering=1, encoding="utf-8",
                errors="backslashreplace", closefd=False)


class Session:
    """The descriptors and wrappers that outlive a single action."""

    def __init__(self):
        self.saved = {descriptor: os.dup(descriptor) for descriptor in SAVED_FDS}
        self.streams = (sys.stdin, sys.stdout, sys.stderr)
        self.devnull = os.open(os.devnull, os.O_RDONLY)

    def restore(self):
        """Restore the saved descriptors and hand back usable wrappers."""
        for descriptor in SAVED_FDS:
            os.dup2(self.saved[descriptor], descriptor)
        self.streams = tuple(stream if _usable(stream) else _rewrap(descriptor)
                             for descriptor, stream in zip(SAVED_FDS, self.streams))
        sys.stdin, sys.stdout, sys.stderr = self.streams


def _bindings(spec):
    """Turn the argv blob into the typed names the runtime prompt expects."""
    if not isinstance(spec, dict):
        raise ProtocolError("worker bindings must be a JSON object")
    root, path, line, case_dir, control = (spec.get(key) for key in
                                           ("root", "path", "line", "case_dir", "control_fd"))
    if not all(isinstance(value, str) for value in (root, path, case_dir)):
        raise ProtocolError("worker bindings need root, path and case_dir strings")
    if type(line) is not int or type(control) is not int:
        raise ProtocolError("worker bindings need an integer line and control descriptor")
    return Path(root), path, line, Path(case_dir), control


def _request(raw):
    """Decode one request frame and return its id, program and proposal path."""
    try:
        value = json.loads(raw)
    except ValueError as exc:
        raise ProtocolError("worker request is not JSON") from exc
    if not isinstance(value, dict) or set(value) != {"id", "code", "proposal_file"}:
        raise ProtocolError("unexpected worker request shape")
    if type(value["id"]) is not int or not isinstance(value["code"], str):
        raise ProtocolError("worker request needs an integer id and a program")
    target = value["proposal_file"]
    if target is not None and not isinstance(target, str):
        raise ProtocolError("proposal_file must be a path or null")
    return value["id"], value["code"], None if target is None else Path(target)


def _action(session, namespace, code, proposal_file):
    """Run one program, returning its diagnostic or its captured output."""
    namespace["proposal_file"] = proposal_file
    stdout, stderr = Capture(), Capture()
    captures = (stdout, stderr)
    pipes = (os.pipe(), os.pipe())
    threads = [threading.Thread(target=_drain, args=(pipe[0], capture), daemon=True)
               for pipe, capture in zip(pipes, captures)]
    for thread in threads:
        thread.start()
    failure = None
    try:
        _flush(session.streams)
        # fd 0 stays off the request pipe, and both output descriptors become
        # private pipes so one action's text and flags belong to that action.
        os.dup2(session.devnull, 0)
        os.dup2(pipes[0][1], 1)
        os.dup2(pipes[1][1], 2)
        for _, write_fd in pipes:
            os.close(write_fd)
        try:
            exec(compile(code, "<action>", "exec"), namespace)
        except (Exception, SystemExit) as exc:
            detail = _diagnostic(exc)
            failure = f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__
        finally:
            _flush(session.streams)
    finally:
        # Restoring the saved descriptors ends both capture pipes and gives the
        # wrappers back, even when the program rebound or closed them.
        session.restore()
        deadline = time.monotonic() + JOIN_SECONDS
        for thread, capture in zip(threads, captures):
            thread.join(max(0.0, deadline - time.monotonic()))
            if thread.is_alive():
                # A surviving descendant still holds this pipe open.
                capture.discard()
    if failure is not None:
        return failure, None
    stdout_text, stdout_truncated = stdout.text()
    stderr_text, stderr_truncated = stderr.text()
    return None, {"stdout": stdout_text, "stderr": stderr_text,
                  "stdout_truncated": stdout_truncated, "stderr_truncated": stderr_truncated}


def _send(control, frame):
    """Write one complete reply line to the control descriptor."""
    data = (json.dumps(frame) + "\n").encode("utf-8")
    try:
        while data:
            data = data[os.write(control, data):]
    except OSError as exc:
        raise ProtocolError("control channel is closed") from exc


def main():
    root, path, line, case_dir, control = _bindings(json.loads(sys.argv[1]))
    # A program's own descendants must not keep the reply channel open after it exits.
    os.set_inheritable(control, False)
    sys.argv = sys.argv[:1]
    session = Session()
    # This request buffer is opened before any action can replace fd 0.
    requests = os.fdopen(os.dup(0), "rb")
    namespace = {"root": root, "path": path, "line": line, "case_dir": case_dir,
                 "proposal_file": None, "__name__": "__action__"}
    try:
        for raw in requests:
            request_id, code, proposal_file = _request(raw)
            failure, result = _action(session, namespace, code, proposal_file)
            if failure is None:
                _send(control, {"id": request_id, "ok": True, "result": result})
            else:
                _send(control, {"id": request_id, "ok": False, "error": failure})
    finally:
        requests.close()


if __name__ == "__main__":
    main()
