"""IPython REPL integration for pyghidra-mcp.

Launches an interactive Python REPL with live Ghidra objects in the namespace,
running alongside the MCP server. In GUI mode, provides helpers that query
live GUI state (current location, selection, etc.) through the Swing EDT.

Provides a ``GhidraInterpreter`` wrapper that dynamically fetches the current
program from the GUI's ProgramManager, so convenience methods (toAddr,
createFunction, etc.) always work against the active program — no manual
``set_program()`` needed.
"""

import logging
import time
from typing import Any

logger = logging.getLogger(__name__)

# Track which Ghidra tool window was last focused so
# interpreter_get_current_program returns the right one.
_last_active_tool: Any = None
_focus_tracker_installed: bool = False


def _install_focus_tracker(context: Any) -> None:
    """Install a global AWT event listener so we always know which Ghidra
    tool window was last activated, even when the user switches to a terminal.

    Uses ``Toolkit.addAWTEventListener`` with ``WINDOW_EVENT_MASK`` and
    ``WINDOW_FOCUS_EVENT_MASK`` to catch *all* window activation/focus
    events — this is more reliable than per-frame ``WindowListener`` which
    may not fire on Linux when switching between same-application windows.
    """
    import jpype
    from java.awt import AWTEvent, Toolkit  # type: ignore
    from java.awt.event import AWTEventListener, WindowEvent  # type: ignore

    def _event_dispatched(e):
        if not isinstance(e, WindowEvent):
            return
        eid = e.getID()
        if eid not in (WindowEvent.WINDOW_ACTIVATED, WindowEvent.WINDOW_GAINED_FOCUS):
            return
        window = e.getWindow()
        global _last_active_tool
        for tool in context.project.getToolServices().getRunningTools():
            frame = tool.getToolFrame()
            if frame is not None and frame == window:
                _last_active_tool = tool
                break

    tracker = jpype.JProxy(
        AWTEventListener,
        dict={"eventDispatched": _event_dispatched},
    )
    mask = AWTEvent.WINDOW_EVENT_MASK | AWTEvent.WINDOW_FOCUS_EVENT_MASK

    def _do():
        global _focus_tracker_installed
        Toolkit.getDefaultToolkit().addAWTEventListener(tracker, mask)
        _focus_tracker_installed = True
        # Record whichever tool window is currently active
        for tool in context.project.getToolServices().getRunningTools():
            frame = tool.getToolFrame()
            if frame is not None and frame.isActive():
                global _last_active_tool
                _last_active_tool = tool

    context.run_on_swing(_do)


class GhidraInterpreter:
    """Wrapper that provides pyghidra FlatProgramAPI convenience methods
    by dynamically fetching the current program from the GUI.

    Uses ``__getattr__`` to delegate any attribute lookup to a
    ``FlatProgramAPI(program)`` constructed for the currently active program.
    This means *every* FlatProgramAPI method is automatically available
    without manual per-method wrappers.  Only methods that need custom
    logic (e.g. ``getCurrentProgram`` which fetches from the GUI rather
    than the API's internal field) are defined explicitly.

    GhidraScript-level methods (``getState``, ``runCommand``) that are
    used by ghidralib are also provided — they delegate to a
    ``PyGhidraScript`` instance rather than FlatProgramAPI.
    """

    def __init__(self, context: Any):
        self._context = context
        self._flat_api_cache: dict[int, Any] = {}
        self._script: Any | None = None

    def _get_current_program(self) -> Any:
        """Get the currently active program from the GUI (via Swing EDT)."""
        prog = interpreter_get_current_program(self._context)
        if prog is not None:
            return prog
        raise RuntimeError("No program is currently open.")

    def _get_flat_api(self, program: Any) -> Any:
        """Get or create a FlatProgramAPI for the given program."""
        pid = id(program)
        if pid not in self._flat_api_cache:
            from ghidra.program.flatapi import FlatProgramAPI

            self._flat_api_cache[pid] = FlatProgramAPI(program)
        return self._flat_api_cache[pid]

    def _get_script(self) -> Any:
        """Get or create a PyGhidraScript for GhidraScript-level methods."""
        if self._script is None:
            from pyghidra.script import PyGhidraScript

            self._script = PyGhidraScript()
        return self._script

    def _refresh_script_state(self) -> None:
        """Refresh the underlying Java GhidraScript's state so it reflects
        the currently active GUI tool, program, and cursor location.

        Called before every ``getState()`` so the state is always current.
        """
        from ghidra.app.script import GhidraState

        def _build_state():
            program = interpreter_get_current_program(self._context)
            tool = _last_active_tool
            if tool is None:
                for t in self._context.project.getToolServices().getRunningTools():
                    tool = t
                    break

            location = None
            selection = None
            highlight = None

            if tool is not None:
                try:
                    from ghidra.app.services import CodeViewerService

                    cvs = tool.getService(CodeViewerService)
                    if cvs is not None:
                        location = cvs.getCurrentLocation()
                        selection = cvs.getCurrentSelection()
                        highlight = cvs.getCurrentHighlight()
                except Exception:
                    pass

            return GhidraState(
                tool,
                self._context.project,
                program,
                location,
                selection,
                highlight,
            )

        state = self._context.run_on_swing(_build_state)
        if state is not None:
            from ghidra.app.script import ScriptControls

            script = self._script._script
            writer = script.getWriter() if hasattr(script, "getWriter") else None
            monitor = script.getMonitor() if hasattr(script, "getMonitor") else None
            if writer is None:
                from java.io import PrintWriter  # type: ignore
                from java.lang import System  # type: ignore

                writer = PrintWriter(System.out)
            if monitor is None:
                from ghidra.util.task import TaskMonitor  # type: ignore

                monitor = TaskMonitor.DUMMY
            script.set(state, ScriptControls(writer, None, monitor))

    # -- Methods with custom logic (not simple FlatProgramAPI delegation) --

    def getCurrentProgram(self) -> Any:
        """Return the currently active program (fetched from the GUI,
        not from a FlatProgramAPI's internal field)."""
        return self._get_current_program()

    # -- GhidraScript-level methods (not on FlatProgramAPI) --
    # ghidralib uses getState() and runCommand() which are GhidraScript methods.
    # These must delegate to a PyGhidraScript, not FlatProgramAPI.
    # We refresh the script's GhidraState before each call so it always
    # reflects the currently active GUI tool/program/location.

    def getState(self) -> Any:
        self._refresh_script_state()
        return self._get_script().getState()

    def runCommand(self, cmd: Any) -> Any:
        self._refresh_script_state()
        return self._get_script().runCommand(cmd)

    # -- Properties that ghidralib may access --

    @property
    def programFile(self) -> Any:
        return self._get_current_program().getExecutablePath()

    @property
    def currentAddress(self) -> Any:
        return self._get_current_program().getMinAddress()

    # -- Dynamic delegation --
    # Any attribute not defined above is looked up on a FlatProgramAPI
    # constructed for the current program.  This gives access to every
    # FlatProgramAPI method without manual wrappers: toAddr, createFunction,
    # getFunctionContaining, find, findBytes, getByte, getReferencesFrom,
    # removeSymbol(address, name), removeFunctionAt, createBookmark, etc.
    #
    # We return a ``_FlatApiMethod`` proxy instead of the raw bound method
    # so that program resolution is deferred to call time.  This is critical
    # because ``__getattr__`` may be invoked (e.g. by ghidralib's module-level
    # ``toAddr = get_current_interpreter().toAddr``) before any program is open.

    # Cache the FlatProgramAPI Java class to avoid repeated JPype lookups
    _flat_api_class: Any = None

    def __getattr__(self, name: str) -> Any:
        # Guard against infinite recursion during unpickling / copy
        if name.startswith("_"):
            raise AttributeError(name)
        # Verify the name actually exists on FlatProgramAPI so we raise
        # AttributeError eagerly for typos / unknown names, while still
        # deferring the program-dependent resolution to call time.
        if GhidraInterpreter._flat_api_class is None:
            from ghidra.program.flatapi import FlatProgramAPI

            GhidraInterpreter._flat_api_class = FlatProgramAPI

        if not hasattr(GhidraInterpreter._flat_api_class, name):
            raise AttributeError(
                f"'{type(self).__name__}' and FlatProgramAPI have no attribute '{name}'"
            )
        return _FlatApiMethod(self, name)


class _FlatApiMethod:
    """Lazy proxy for a FlatProgramAPI method on the GhidraInterpreter.

    Resolves the current program and delegates to the corresponding
    FlatProgramAPI method only when called — not at attribute-access time.
    This allows ``get_current_interpreter().toAddr`` to succeed even when
    no program is open yet (the error surfaces when *calling* toAddr).
    """

    __slots__ = ("_interpreter", "_name")

    def __init__(self, interpreter: GhidraInterpreter, name: str):
        self._interpreter = interpreter
        self._name = name

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        program = self._interpreter._get_current_program()
        api = self._interpreter._get_flat_api(program)
        method = getattr(api, self._name)
        return method(*args, **kwargs)

    def __repr__(self) -> str:
        return f"<flatapi {self._name}>"


class _LazyProgramAttr:
    """Lazy proxy for a program-derived attribute (program, listing, etc.).

    Resolves the current program and applies the extractor function on every
    access, so the value always reflects the currently active program.
    Any attribute access or method call is forwarded to the resolved object.
    """

    def __init__(self, context: Any, extractor: Any):
        # Use object.__setattr__ to avoid triggering our __setattr__
        object.__setattr__(self, "_lazy_context", context)
        object.__setattr__(self, "_lazy_extractor", extractor)

    def _resolve(self) -> Any:
        ctx = object.__getattribute__(self, "_lazy_context")
        ext = object.__getattribute__(self, "_lazy_extractor")
        prog = interpreter_get_current_program(ctx)
        if prog is None:
            return None
        return ext(prog)

    def __getattr__(self, name: str) -> Any:
        resolved = self._resolve()
        if resolved is None:
            raise AttributeError(f"No program open (accessing {name})")
        return getattr(resolved, name)

    def __repr__(self) -> str:
        resolved = self._resolve()
        if resolved is None:
            return "<no program>"
        return repr(resolved)

    def __str__(self) -> str:
        resolved = self._resolve()
        if resolved is None:
            return "<no program>"
        return str(resolved)


def interpreter_get_current_program(context: Any) -> Any:  # noqa: C901
    """Get the currently active program from the GUI's focused tool.

    When multiple CodeBrowser windows are open, we use the tool that
    was last focused (tracked via a WindowListener). Falls back to
    the first tool with a ProgramManager, then to the first program
    in the context dict.

    Auto-installs the focus tracker on first call if not yet installed.
    """
    # Lazy-install focus tracker so it runs after tools are open
    if not _focus_tracker_installed:
        _install_focus_tracker(context)

    from ghidra.app.services import ProgramManager

    def _do():  # noqa: C901
        # Prefer the last-focused tool
        if _last_active_tool is not None:
            pm = _last_active_tool.getService(ProgramManager)
            if pm is not None:
                prog = pm.getCurrentProgram()
                if prog is not None:
                    return prog

        # Fallback: currently active frame (in case tracker missed it)
        for tool in context.project.getToolServices().getRunningTools():
            frame = tool.getToolFrame()
            if frame is not None and frame.isActive():
                pm = tool.getService(ProgramManager)
                if pm is not None:
                    prog = pm.getCurrentProgram()
                    if prog is not None:
                        return prog

        # Fallback: first tool with a ProgramManager
        for tool in context.project.getToolServices().getRunningTools():
            pm = tool.getService(ProgramManager)
            if pm is not None:
                prog = pm.getCurrentProgram()
                if prog is not None:
                    return prog

        return None

    prog = context.run_on_swing(_do)
    if prog is not None:
        return prog
    if context.programs:
        first_key = next(iter(context.programs))
        return context.programs[first_key].program
    return None


def _register_interpreter(interpreter: GhidraInterpreter) -> None:
    """Register the GhidraInterpreter as ``_headless_interpreter`` and patch
    ``get_current_interpreter`` so libraries (like ghidralib) find it."""
    import pyghidra.script

    pyghidra.script._headless_interpreter = interpreter

    _orig = pyghidra.script.get_current_interpreter

    def _patched_get_current_interpreter():
        if pyghidra.script._headless_interpreter is not None:
            return pyghidra.script._headless_interpreter
        return _orig()

    pyghidra.script.get_current_interpreter = _patched_get_current_interpreter
    logger.info("Registered GhidraInterpreter as _headless_interpreter")


def _interpreter_namespace(interpreter: GhidraInterpreter) -> dict[str, Any]:
    """Expose the interpreter's convenience methods as top-level REPL helpers.

    ``__getattr__`` on GhidraInterpreter returns ``_FlatApiMethod`` proxies
    that defer program resolution to call time, so ``getattr`` is safe even
    when no program is open yet.  We also expose explicitly-defined methods
    (getCurrentProgram, getState, runCommand) directly.
    """
    ns: dict[str, Any] = {}
    ns["interpreter"] = interpreter

    # Methods that ghidralib imports from the interpreter:
    #   toAddr, createFunction, getDataAt, createLabel, getState, createData,
    #   clearListing, getInstructionAt, getBytes, getMonitor, removeSymbol,
    #   getCurrentProgram, disassemble, analyzeChanges, setBytes, runCommand
    # Plus commonly-used FlatProgramAPI methods for direct REPL access:
    attrs = [
        # -- ghidralib imports --
        "toAddr",
        "createFunction",
        "getDataAt",
        "createLabel",
        "getState",
        "createData",
        "clearListing",
        "getInstructionAt",
        "getBytes",
        "getMonitor",
        "removeSymbol",
        "getCurrentProgram",
        "disassemble",
        "analyzeChanges",
        "setBytes",
        "runCommand",
        # -- commonly-used FlatProgramAPI methods --
        "getFunctionAt",
        "getFunctionContaining",
        "getSymbolAt",
        "getAddressFactory",
        "getByte",
        "getReferencesTo",
        "getReferencesFrom",
        "setEOLComment",
        "setPreComment",
        "setPostComment",
        "setPlateComment",
        "setRepeatableComment",
        "getEOLComment",
        "getPreComment",
        "getPostComment",
        "getPlateComment",
        "getRepeatableComment",
        "createBookmark",
        "getBookmarks",
        "removeBookmark",
        "find",
        "findBytes",
        "findStrings",
        "removeFunctionAt",
        "removeData",
        "saveProgram",
        "start",
        "end",
    ]
    for attr in attrs:
        ns[attr] = getattr(interpreter, attr)

    return ns


def _build_common_namespace(context: Any) -> dict[str, Any]:
    """Build the namespace shared by headless and GUI REPLs."""
    ns: dict[str, Any] = {}

    ns["context"] = context
    ns["project"] = context.project

    # Refresh programs from GUI state so the dict is populated
    context.refresh_programs()
    ns["programs"] = context.programs

    # Convenience: current program and its managers.
    # These use lazy proxies so they always reflect the currently
    # active program, even after switch_program or window focus changes.
    ns["program"] = _LazyProgramAttr(context, lambda p: p)
    ns["listing"] = _LazyProgramAttr(context, lambda p: p.getListing())
    ns["symbol_table"] = _LazyProgramAttr(context, lambda p: p.getSymbolTable())
    ns["function_manager"] = _LazyProgramAttr(context, lambda p: p.getFunctionManager())

    # Direct access to ghidra Java packages via JPype
    try:
        import jpype

        ns["ghidra"] = jpype.JPackage("ghidra")
        ns["java"] = jpype.JPackage("java")
    except Exception:
        pass

    # Expose context protocol methods as top-level helpers
    ns["list_binaries"] = context.list_binaries
    ns["get_program_info"] = context.get_program_info

    # Register interpreter so get_current_interpreter() works
    interpreter = GhidraInterpreter(context)
    _register_interpreter(interpreter)
    ns.update(_interpreter_namespace(interpreter))

    # get_current_interpreter itself, for libraries that call it
    from pyghidra.script import get_current_interpreter

    ns["get_current_interpreter"] = get_current_interpreter

    return ns


# ---------------------------------------------------------------------------
# GUI-specific REPL helpers
# ---------------------------------------------------------------------------


def _get_active_tool(context: Any) -> Any:
    """Return the last-focused Ghidra tool, falling back to the first
    running tool.  Uses the same focus-tracking logic as the interpreter
    so all GUI helpers are consistent."""
    tool = _last_active_tool
    if tool is not None:
        return tool
    for t in context.project.getToolServices().getRunningTools():
        return t
    return None


def _gui_get_current_location(context: Any) -> Any:
    """Return the current cursor location in the active CodeViewer."""

    def _do():
        from ghidra.app.services import CodeViewerService

        tool = _get_active_tool(context)
        if tool is None:
            return None
        cvs = tool.getService(CodeViewerService)
        if cvs is None:
            return None
        return cvs.getCurrentLocation()

    return context.run_on_swing(_do)


def _gui_get_current_program(context: Any) -> Any:
    """Return the program currently active in the GUI."""

    def _do():
        from ghidra.app.services import ProgramManager

        tool = _get_active_tool(context)
        if tool is None:
            return None
        pm = tool.getService(ProgramManager)
        if pm is None:
            return None
        return pm.getCurrentProgram()

    return context.run_on_swing(_do)


def _gui_get_current_selection(context: Any) -> Any:
    """Return the current selection (highlighted address ranges) in the GUI."""

    def _do():
        from ghidra.app.services import CodeViewerService

        tool = _get_active_tool(context)
        if tool is None:
            return None
        cvs = tool.getService(CodeViewerService)
        if cvs is None:
            return None
        sel = cvs.getCurrentSelection()
        if sel is None or sel.isEmpty():
            return None
        return sel

    return context.run_on_swing(_do)


def _gui_get_current_function(context: Any) -> Any:
    """Return the Function containing the current cursor location."""

    def _do():
        from ghidra.app.services import CodeViewerService, ProgramManager

        tool = _get_active_tool(context)
        if tool is None:
            return None
        pm = tool.getService(ProgramManager)
        current_prog = pm.getCurrentProgram() if pm else None
        cvs = tool.getService(CodeViewerService)
        if cvs is None or current_prog is None:
            return None
        loc = cvs.getCurrentLocation()
        if loc is None:
            return None
        fm = current_prog.getFunctionManager()
        return fm.getFunctionContaining(loc.getAddress())

    return context.run_on_swing(_do)


def _switch_program(context: Any, binary_name: str) -> dict[str, Any]:
    """Switch to a program and update the focus tracker so subsequent
    queries (get_current_program, etc.) use the tool where the program
    was opened."""
    global _last_active_tool

    result = context.set_current_program(binary_name)

    # Find the tool that now has this program as current and update the
    # focus tracker so all REPL helpers query the right tool.
    from ghidra.app.services import ProgramManager

    def _find_tool():
        for tool in context.project.getToolServices().getRunningTools():
            pm = tool.getService(ProgramManager)
            if pm is not None:
                prog = pm.getCurrentProgram()
                if prog is not None and prog.getName() == binary_name:
                    return tool
        # Fallback: if we can't find by name, just return the tool that has
        # *any* current program (switch_program already made it current)
        for tool in context.project.getToolServices().getRunningTools():
            pm = tool.getService(ProgramManager)
            if pm is not None and pm.getCurrentProgram() is not None:
                return tool
        return None

    new_tool = context.run_on_swing(_find_tool)
    if new_tool is not None:
        _last_active_tool = new_tool

    return result


def _gui_get_context(context: Any) -> dict[str, Any]:
    """Return a dict describing the currently active GUI state, using
    the focus-tracked tool rather than the first tool with a ProgramManager."""

    def _do():
        from ghidra.app.services import CodeViewerService, ProgramManager

        tool = _get_active_tool(context)
        result: dict[str, Any] = {}

        if tool is not None:
            pm = tool.getService(ProgramManager)
            current_program = pm.getCurrentProgram() if pm else None
            if current_program is not None:
                domain_file = current_program.getDomainFile()
                if domain_file:
                    result["active_program"] = str(domain_file.getPathname())
                else:
                    result["active_program"] = str(current_program.getName())

            # Provider name — reuse context's extraction logic
            provider_name = context._extract_provider_name(tool)
            if provider_name:
                result["active_provider"] = provider_name

            # Location info
            cvs = tool.getService(CodeViewerService) if tool else None
            if cvs is not None:
                loc = cvs.getCurrentLocation()
                if loc is not None:
                    result["current_address"] = str(loc.getAddress())

        return result

    return context.run_on_swing(_do)


def _build_gui_namespace(context: Any, ns: dict[str, Any]) -> dict[str, Any]:
    """Add GUI-specific helpers to the REPL namespace."""
    ns["run_on_swing"] = context.run_on_swing

    ns["get_current_location"] = lambda: _gui_get_current_location(context)
    ns["get_current_program"] = lambda: _gui_get_current_program(context)
    ns["get_current_selection"] = lambda: _gui_get_current_selection(context)
    ns["get_current_function"] = lambda: _gui_get_current_function(context)
    ns["get_open_programs"] = context.list_open_programs
    ns["get_gui_context"] = lambda: _gui_get_context(context)
    ns["switch_program"] = lambda name: _switch_program(context, name)

    return ns


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def launch_repl(context: Any, *, gui_mode: bool = False) -> None:
    """Launch an IPython REPL with live Ghidra objects.

    Args:
        context: The PyGhidraContext or GuiPyGhidraContext instance.
        gui_mode: Whether the server is running in GUI mode.
    """
    try:
        import IPython
    except ImportError:
        print(
            "IPython is required for the REPL. Install it with:\n"
            "  pip install pyghidra-mcp[repl]\n"
            "  # or\n"
            "  pip install ipython"
        )
        return

    ns = _build_common_namespace(context)
    if gui_mode:
        ns = _build_gui_namespace(context, ns)

    logger.info("Launching IPython REPL (gui_mode=%s)", gui_mode)
    IPython.start_ipython(argv=[], user_ns=ns)


def wait_for_context(mcp: Any, timeout: float = 60.0, interval: float = 0.5) -> Any:
    """Wait until mcp._pyghidra_context is set (needed for GUI mode where
    context initialization is async)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        ctx = getattr(mcp, "_pyghidra_context", None)
        if ctx is not None:
            return ctx
        time.sleep(interval)
    raise RuntimeError("Timed out waiting for pyghidra context initialization.")
