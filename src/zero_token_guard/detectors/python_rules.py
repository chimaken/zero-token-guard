"""Python vulnerability rules (issue #18), built on the standard `ast` module.

Working on the syntax tree instead of text means comments, strings that merely mention
`eval`, and parameterized queries are never confused with the real thing. Files that do not
parse are skipped silently.

Rules:
- ZTG-PY-001 SQL built with an f-string, `+`, `%` or `.format()` and passed to `execute`
  (also through a variable assigned in the same function).
- ZTG-PY-002 `eval` / `exec` on anything but a constant.
- ZTG-PY-003 `shell=True` (or `os.system` / `os.popen`) with a command that is not constant.
- ZTG-PY-004 TLS certificate checks turned off (`verify=False`, unverified SSL contexts).
- ZTG-PY-005 `pickle` / `marshal` / `dill` loads, and `yaml.load` without a safe loader.
- ZTG-PY-006 `DEBUG = True` hardcoded in a settings file that is not a dev/test one, or a
  Flask app started with `app.run(debug=True)`, which turns on the interactive debugger.
- ZTG-PY-007 A password, token or key passed to a logging call (`logger.info(...)`).
- ZTG-PY-008 A traceback sent to the client: `traceback.format_exc()` inside a web response
  (`jsonify`, `Response`, `HTTPException`...) or returned with an error status (`..., 500`).
- ZTG-PY-009 A file opened, sent, saved or deleted at a path taken from the request
  (`open(request.args["f"])`, `send_file(name)` for a route parameter, an upload saved under
  the client's file name).
- ZTG-PY-010 A URL taken from the request fetched by the server (`requests.get(url)`,
  `httpx`, `urlopen`), unless the scheme and host are written in the code.
- ZTG-PY-011 CSRF protection turned off: Django's `@csrf_exempt`, Flask-WTF's
  `WTF_CSRF_ENABLED = False`. Test and development settings are not reported.

Input from the request is followed through variables of the same function, f-strings,
`os.path.join` and `/`; any other call (`secure_filename`, `basename`) counts as a check.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from zero_token_guard.detectors.base import PYTHON_EXTENSIONS, Detector, SourceFile
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.rules import Rule, register

DETECTOR_NAME = "python"


def _register(rule_id, title, cwe, owasp, fix_hint, cheat_sheet, severity=Severity.HIGH) -> Rule:
    return register(
        Rule(rule_id, title, severity, cwe, owasp, fix_hint, cheat_sheet, DETECTOR_NAME)
    )


SQL_RULE = _register(
    "ZTG-PY-001",
    "SQL injection",
    "CWE-89",
    "A05",
    "use a parameterized query: execute(sql, params) with placeholders, never string building",
    "SQL_Injection_Prevention_Cheat_Sheet",
)
EVAL_RULE = _register(
    "ZTG-PY-002",
    "Code injection with eval/exec",
    "CWE-95",
    "A05",
    "parse the data instead (json.loads, ast.literal_eval) or map the input to allowed actions",
    "Injection_Prevention_Cheat_Sheet",
)
SHELL_RULE = _register(
    "ZTG-PY-003",
    "OS command injection",
    "CWE-78",
    "A05",
    "pass the command as a list without shell=True, e.g. subprocess.run(['ls', path])",
    "OS_Command_Injection_Defense_Cheat_Sheet",
)
TLS_RULE = _register(
    "ZTG-PY-004",
    "TLS certificate verification disabled",
    "CWE-295",
    "A07",
    "keep certificate verification on; pass verify='path/to/ca.pem' for a private CA",
    "Transport_Layer_Security_Cheat_Sheet",
)
DESERIALIZATION_RULE = _register(
    "ZTG-PY-005",
    "Unsafe deserialization",
    "CWE-502",
    "A08",
    "use json or yaml.safe_load for data you did not create; never unpickle untrusted data",
    "Deserialization_Cheat_Sheet",
)
DEBUG_RULE = _register(
    "ZTG-PY-006",
    "Debug mode hardcoded on",
    "CWE-489",
    "A02",
    "read DEBUG from an environment variable and keep it False in production",
    "Django_Security_Cheat_Sheet",
)
LOG_SECRET_RULE = _register(
    "ZTG-PY-007",
    "Secret written to a log",
    "CWE-532",
    "A09",
    "log that the value was used, never the value itself; mask it if it must be identified",
    "Logging_Cheat_Sheet",
)
TRACEBACK_RULE = _register(
    "ZTG-PY-008",
    "Error details sent to the client",
    "CWE-209",
    "A10",
    "log the traceback on the server and answer with a generic message and an error ID",
    "Error_Handling_Cheat_Sheet",
)
PATH_RULE = _register(
    "ZTG-PY-009",
    "Path traversal",
    "CWE-22",
    "A01",
    "keep only the file name (secure_filename, os.path.basename) and serve it from a fixed "
    "folder, e.g. send_from_directory(folder, name)",
    "Input_Validation_Cheat_Sheet",
)
SSRF_RULE = _register(
    "ZTG-PY-010",
    "Server-side request forgery",
    "CWE-918",
    "A01",
    "never fetch a URL taken from the request; keep a fixed base URL or check the host "
    "against a list of allowed hosts",
    "Server_Side_Request_Forgery_Prevention_Cheat_Sheet",
)
CSRF_RULE = _register(
    "ZTG-PY-011",
    "CSRF protection turned off",
    "CWE-352",
    "A01",
    "keep CSRF protection on; an API that does not use cookies can send its token in a header",
    "Cross-Site_Request_Forgery_Prevention_Cheat_Sheet",
)

SQL_METHODS = frozenset(
    {"execute", "executemany", "executescript", "mogrify", "raw", "read_sql", "read_sql_query"}
)
SQL_WRAPPERS = frozenset({"text", "sql", "SQL"})
SUBPROCESS_FUNCTIONS = frozenset({"run", "call", "check_call", "check_output", "Popen"})
SHELL_FUNCTIONS = frozenset({"system", "popen"})
HTTP_FUNCTIONS = frozenset(
    {
        "get", "post", "put", "patch", "delete", "head", "options", "request", "send",
        "Client", "AsyncClient", "Session", "stream", "urlopen",
    }
)  # fmt: skip
UNSAFE_LOADERS = frozenset({"Loader", "UnsafeLoader", "FullLoader"})
PICKLE_MODULES = frozenset({"pickle", "cPickle", "_pickle", "dill", "marshal", "cloudpickle"})

#: Logging methods, called on something named like a logger (`logger`, `log`, `self.logger`).
LOG_METHODS = frozenset(
    {"debug", "info", "warning", "warn", "error", "critical", "exception", "fatal", "log"}
)
#: The last word of a name that holds a secret: `password`, `user.password`, `access_token`.
SECRET_WORDS = frozenset(
    {"password", "passwd", "pwd", "passphrase", "secret", "token", "apikey", "credential",
     "credentials"}
)  # fmt: skip
#: Two-word endings that hold a secret: `api_key`, `SECRET_KEY`, `privateKey`.
SECRET_PAIRS = frozenset({("api", "key"), ("secret", "key"), ("private", "key"), ("access", "key")})
#: Calls whose result still shows the value they get (anything else, such as `len` or `mask`,
#: is taken to hide it).
SHOWING_CALLS = frozenset({"str", "repr", "format", "dumps", "dict"})
#: Functions that build a web response (Flask, Django, FastAPI, Starlette).
RESPONSE_CALLS = frozenset(
    {
        "jsonify", "make_response", "Response", "HttpResponse", "JsonResponse",
        "HttpResponseServerError", "JSONResponse", "HTMLResponse", "PlainTextResponse",
        "HTTPException", "abort",
    }
)  # fmt: skip
TRACEBACK_FUNCTIONS = frozenset({"format_exc", "format_exception", "format_tb", "format_stack"})

#: Parts of the web request that the client controls (Flask, Django, FastAPI, Starlette...).
REQUEST_INPUTS = frozenset(
    {
        "args", "form", "values", "files", "json", "data", "get_json", "get_data", "cookies",
        "GET", "POST", "FILES", "COOKIES", "body", "query_params", "path_params",
        "match_info", "query",
    }
)  # fmt: skip
#: Calls that keep what they get in their result: a path or URL built from input is still
#: input. Any other call (`secure_filename`, `basename`, `int`, a lookup) is taken to check it.
KEEPING_CALLS = frozenset(
    {
        "join", "Path", "PurePath", "PosixPath", "WindowsPath", "joinpath", "str", "format",
        "abspath", "normpath", "realpath", "resolve", "expanduser", "get", "getlist",
        "get_json", "strip", "lower", "urljoin", "with_name", "with_suffix",
    }
)  # fmt: skip
#: Route parameters are input too: `@app.route("/files/<path:name>")`, `@app.get("/f/{name}")`.
ROUTE_PARAMETER = re.compile(r"<(?:\w+:)?(\w+)>|\{(\w+)(?::[^}]*)?\}")
#: Functions that read, write or delete the file at the path they get (first argument).
FILE_FUNCTIONS = {
    "": frozenset({"open", "send_file", "FileResponse"}),
    "io": frozenset({"open"}),
    "flask": frozenset({"send_file"}),
    "os": frozenset({"remove", "unlink", "rmdir", "listdir", "scandir", "rename"}),
    "shutil": frozenset({"rmtree", "copy", "copyfile", "copy2", "move"}),
    "responses": frozenset({"FileResponse"}),
}
#: Methods of a path object (`(folder / name).read_text()`) and of an uploaded file
#: (`upload.save(path)`).
PATH_METHODS = frozenset(
    {"read_text", "read_bytes", "write_text", "write_bytes", "unlink", "rmdir", "open"}
)
#: HTTP clients that fetch the URL they get: `requests.get(url)`, `httpx.post(url)`.
HTTP_CLIENTS = frozenset({"requests", "httpx"})
HTTP_CLIENT_METHODS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream"}
)
#: Settings that turn CSRF protection off when set to False (Flask-WTF).
CSRF_SETTINGS = frozenset({"WTF_CSRF_ENABLED", "WTF_CSRF_CHECK_DEFAULT"})
#: Files and config classes for tests or local development, where CSRF may be off.
NON_PRODUCTION_WORDS = ("test", "dev", "local", "debug", "example", "sample")
#: `run(debug=True)` of these is not Flask's debugger (`asyncio.run(main(), debug=True)`).
OTHER_RUNNERS = frozenset({"asyncio", "uvicorn", "subprocess", "trio", "anyio"})
#: A URL whose scheme and host are written in the code: only the path can change.
FIXED_HOST = re.compile(r"^[a-z][a-z0-9+.\-]*://[^/{}]+/", re.IGNORECASE)

#: Parts of a parsed URL that name its host: `urlparse(url).hostname`, `parsed.netloc`.
HOST_PARTS = frozenset({"hostname", "netloc", "host"})
#: Calls that parse a URL: `urlparse(url)`, `urlsplit(url)`, `httpx.URL(url)`.
URL_PARSERS = frozenset({"urlparse", "urlsplit", "URL"})
#: Calls that end a view, like `raise`: `abort(400)` in Flask.
LEAVING_CALLS = frozenset({"abort"})

#: Settings files where DEBUG = True is fine.
DEV_SETTINGS_WORDS = ("dev", "local", "test", "debug", "example", "sample")

#: How deep `name = <expr>` assignments are followed when looking for string building.
MAX_DEPTH = 3


def _name(node: ast.AST) -> str:
    """`subprocess.run` -> "run", `eval` -> "eval", anything else -> ""."""
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""


def _owner(node: ast.AST) -> str:
    """`subprocess.run` -> "subprocess", `a.b.run` -> "b", `run` -> ""."""
    if isinstance(node, ast.Attribute):
        return _name(node.value)
    return ""


WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


def is_secret_name(name: str) -> bool:
    """`password`, `user_password`, `accessToken`, `SECRET_KEY`: yes. `password_hash`,
    `token_count`, `tokenizer`: no (the last word decides)."""
    words = [w.casefold() for w in WORD.findall(name)]
    if not words:
        return False
    return words[-1] in SECRET_WORDS or tuple(words[-2:]) in SECRET_PAIRS


def _shown_secret(node: ast.AST) -> bool:
    """True if `node`, written to a log, shows a variable, attribute or key named like a
    secret. Values passed through other functions (`len(token)`, `mask(token)`) or compared
    (`token is None`) are not shown."""
    if isinstance(node, ast.Name):
        return is_secret_name(node.id)
    if isinstance(node, ast.Attribute):
        return is_secret_name(node.attr)
    if isinstance(node, ast.Subscript):
        key = node.slice
        return (
            isinstance(key, ast.Constant)
            and isinstance(key.value, str)
            and is_secret_name(key.value)
        )
    if isinstance(node, ast.Call):
        if _name(node.func) not in SHOWING_CALLS:
            return False
        return any(_shown_secret(arg) for arg in [*node.args, *(k.value for k in node.keywords)])
    if isinstance(node, ast.Compare | ast.BoolOp | ast.UnaryOp | ast.Lambda):
        return False
    return any(_shown_secret(child) for child in ast.iter_child_nodes(node))


def _is_logger(node: ast.AST) -> bool:
    """`logging`, `logger`, `log`, `self.logger`, `app.logger`, `LOG`, `_log`."""
    name = _name(node).casefold().strip("_")
    return name in {"log", "logger", "logging"} or name.endswith(("_log", "logger"))


def _mentions_debug(node: ast.AST) -> bool:
    return any("debug" in _name(child).casefold() for child in ast.walk(node))


def _has_traceback(node: ast.AST) -> bool:
    """A `traceback.format_exc()`-like call in `node`, except one shown only in debug mode:
    `traceback.format_exc() if settings.DEBUG else "Internal Server Error"`."""
    if isinstance(node, ast.IfExp) and _mentions_debug(node.test):
        return _has_traceback(node.orelse)
    if (
        isinstance(node, ast.Call)
        and _name(node.func) in TRACEBACK_FUNCTIONS
        and _owner(node.func) == "traceback"
    ):
        return True
    return any(_has_traceback(child) for child in ast.iter_child_nodes(node))


def _error_status(node: ast.AST) -> bool:
    """`(body, 500)`: a returned tuple with an HTTP error status."""
    return isinstance(node, ast.Tuple) and any(
        isinstance(item, ast.Constant) and type(item.value) is int and 400 <= item.value <= 599
        for item in node.elts
    )


def _chain(node: ast.AST) -> list[str]:
    """`request.args.get("f")` -> ["request", "args", "get"]; `self.request.GET["f"]` ->
    ["self", "request", "GET"]. Empty when the chain does not start with a name."""
    names: list[str] = []
    while True:
        if isinstance(node, ast.Attribute):
            names.append(node.attr)
            node = node.value
        elif isinstance(node, ast.Subscript):
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        elif isinstance(node, ast.Name):
            names.append(node.id)
            return names[::-1]
        else:
            return []


def _reads_request(node: ast.AST) -> bool:
    """`request.args["f"]`, `request.files["doc"].filename`, `self.request.GET.get("f")`."""
    names = _chain(node)
    if "request" not in names:
        return False
    return any(name in REQUEST_INPUTS for name in names[names.index("request") + 1 :])


def _route_parameters(node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """Parameters filled from the URL: `@app.route("/files/<name>")` -> {"name"}."""
    found: set[str] = set()
    for decorator in node.decorator_list:
        if not isinstance(decorator, ast.Call):
            continue
        for arg in decorator.args[:1]:
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                found |= {a or b for a, b in ROUTE_PARAMETER.findall(arg.value)}
    arguments = node.args
    names = {a.arg for a in [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]}
    return found & names


def _names_csrf_setting(target: ast.AST) -> bool:
    """`WTF_CSRF_ENABLED = ...`, `app.config["WTF_CSRF_ENABLED"] = ...`, `self.WTF_...`."""
    if isinstance(target, ast.Name | ast.Attribute):
        return _name(target) in CSRF_SETTINGS
    if isinstance(target, ast.Subscript):
        key = target.slice
        return isinstance(key, ast.Constant) and key.value in CSRF_SETTINGS
    return False


def _url_argument(node: ast.Call, name: str, owner: str) -> ast.expr | None:
    """The URL fetched by `requests.get(url)`, `httpx.request("GET", url)` or
    `urllib.request.urlopen(url)`; None for any other call."""
    if name == "urlopen":
        index = 0
    elif owner in HTTP_CLIENTS and name in HTTP_CLIENT_METHODS:
        index = 1 if name == "request" else 0
    else:
        return None
    if len(node.args) > index:
        return node.args[index]
    return _keyword(node, "url")


def _fixed_host(node: ast.AST) -> bool:
    """`f"https://api.example.com/users/{user_id}"`: the input only changes the path."""
    if isinstance(node, ast.JoinedStr):
        first = node.values[0] if node.values else None
    elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add | ast.Mod):
        first = node.left
        while isinstance(first, ast.BinOp) and isinstance(first.op, ast.Add):
            first = first.left
    elif isinstance(node, ast.Call) and _name(node.func) == "format":
        first = node.func.value if isinstance(node.func, ast.Attribute) else None
    else:
        return False
    return (
        isinstance(first, ast.Constant)
        and isinstance(first.value, str)
        and bool(FIXED_HOST.match(first.value))
    )


def _keyword(call: ast.Call, name: str) -> ast.expr | None:
    for keyword in call.keywords:
        if keyword.arg == name:
            return keyword.value
    return None


def _is_constant(node: ast.AST | None, value: object = ...) -> bool:
    if not isinstance(node, ast.Constant):
        return False
    return value is ... or node.value is value


def _is_on(node: ast.AST | None) -> bool:
    """`True` or `1` written in the code (`debug=True`, `debug=1`)."""
    return isinstance(node, ast.Constant) and node.value in (True, 1) and node.value is not False


def _imports_flask(tree: ast.Module) -> bool:
    """`import flask` or `from flask import ...` anywhere in the module."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import) and any(
            alias.name.split(".")[0] == "flask" for alias in node.names
        ):
            return True
        if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "flask":
            return True
    return False


def _is_constant_command(node: ast.AST) -> bool:
    """A command that cannot contain input: a constant string or a list of them."""
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.List | ast.Tuple):
        return all(isinstance(item, ast.Constant) for item in node.elts)
    return False


class _Scope:
    """Every value assigned to each name in one function (or the module), in any branch."""

    def __init__(self, inputs: set[str] | None = None) -> None:
        self.assigned: dict[str, list[ast.expr]] = {}
        #: Parameters that come from the request (route parameters).
        self.inputs = inputs or set()
        #: Names checked against an allow-list on the way here (#187): `url` after
        #: `if urlparse(url).hostname not in ALLOWED_HOSTS: abort(400)`.
        self.checked: set[str] = set()

    def add(self, name: str, value: ast.expr) -> None:
        self.assigned.setdefault(name, []).append(value)


class _Visitor(ast.NodeVisitor):
    def __init__(self, path: Path) -> None:
        self.path = path
        self.findings: list[Finding] = []
        self.scopes = [_Scope()]
        #: The module imports Flask, so `app.run(debug=True)` starts its debugger (#99).
        self.uses_flask = False
        #: Names of the classes around the current node (`class TestingConfig`).
        self.classes: list[str] = []

    # --- scopes ---

    def _visit_function(self, node: ast.AST) -> None:
        routed = isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        if routed:
            self._check_csrf_exempt(node)
        self.scopes.append(_Scope(_route_parameters(node) if routed else None))
        self.generic_visit(node)
        self.scopes.pop()

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function
    visit_Lambda = _visit_function

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._check_csrf_exempt(node)
        self.classes.append(node.name)
        self.generic_visit(node)
        self.classes.pop()

    def visit_Assign(self, node: ast.Assign) -> None:
        self.generic_visit(node)
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.scopes[-1].add(target.id, node.value)
                self.scopes[-1].checked.discard(target.id)  # a new value is not checked
            if _names_csrf_setting(target) and _is_constant(node.value, False):
                self._report_csrf_off(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.generic_visit(node)
        if isinstance(node.target, ast.Name) and node.value is not None:
            self.scopes[-1].add(node.target.id, node.value)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        # `query += f"... {x}"` makes `query` dynamic.
        self.generic_visit(node)
        if isinstance(node.target, ast.Name) and isinstance(node.op, ast.Add):
            added = ast.BinOp(left=ast.Constant(""), op=ast.Add(), right=node.value)
            self.scopes[-1].add(node.target.id, added)

    # --- allow-list checks (#187) ---

    def visit_If(self, node: ast.If) -> None:
        """A branch that runs only for allowed values protects what it contains, and a branch
        for values outside the list that leaves (`abort`, `raise`, `return`) protects the rest
        of the function."""
        self.visit(node.test)
        scope = self.scopes[-1]
        when_true = self._allowed(node.test, outcome=True)
        when_false = self._allowed(node.test, outcome=False)
        self._visit_branch(node.body, when_true)
        self._visit_branch(node.orelse, when_false)
        if _leaves(node.body):
            scope.checked |= when_false
        if node.orelse and _leaves(node.orelse):
            scope.checked |= when_true

    def _visit_branch(self, statements: list[ast.stmt], checked: set[str]) -> None:
        scope = self.scopes[-1]
        added = checked - scope.checked
        scope.checked |= added
        for statement in statements:
            self.visit(statement)
        scope.checked -= added

    def _allowed(self, test: ast.AST, outcome: bool) -> set[str]:
        """Names that are on an allow-list when `test` is `outcome`: `url` for
        `urlparse(url).hostname in ALLOWED_HOSTS` when True, or for `not in` when False."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self._allowed(test.operand, not outcome)
        if isinstance(test, ast.BoolOp):
            # `a and b` true means both are; `a or b` false means neither is.
            if isinstance(test.op, ast.And) == outcome:
                return set().union(*(self._allowed(value, outcome) for value in test.values))
            return set()
        if not (isinstance(test, ast.Compare) and len(test.ops) == 1):
            return set()
        op, left, right = test.ops[0], test.left, test.comparators[0]
        if isinstance(op, ast.In | ast.NotIn):
            # A list, set or name of allowed values; not a string, nor the request itself.
            if isinstance(right, ast.Constant) or self._from_request(right):
                return set()
            checked, positive = self._checked_value(left), isinstance(op, ast.In)
        elif isinstance(op, ast.Eq | ast.NotEq):
            checked, other = self._checked_value(left), right
            if checked is None:
                checked, other = self._checked_value(right), left
            if not (_is_constant(other) or isinstance(other, ast.Name | ast.Attribute)):
                return set()
            if self._from_request(other):
                return set()
            positive = isinstance(op, ast.Eq)
        else:
            return set()
        return {checked} if checked is not None and positive == outcome else set()

    def _checked_value(self, node: ast.AST, depth: int = 0) -> str | None:
        """The variable that a compared value stands for: `url` for `url`, for
        `urlparse(url).hostname`, and for `host` after `host = urlparse(url).netloc`."""
        if depth > MAX_DEPTH:
            return None
        if isinstance(node, ast.Attribute) and node.attr in HOST_PARTS:
            return self._url_owner(node.value, depth + 1)
        if isinstance(node, ast.Name):
            values = self.scopes[-1].assigned.get(node.id, [])
            owners = {self._host_owner(value, depth + 1) for value in values}
            if len(owners) == 1 and None not in owners:
                return owners.pop()
            return node.id
        return None

    def _host_owner(self, node: ast.AST, depth: int) -> str | None:
        """For `urlparse(url).hostname`, `url`; None for anything that is not a host."""
        if isinstance(node, ast.Attribute) and node.attr in HOST_PARTS and depth <= MAX_DEPTH:
            return self._url_owner(node.value, depth + 1)
        return None

    def _url_owner(self, node: ast.AST, depth: int) -> str | None:
        """For `urlparse(url)`, `urlparse(str(url))` or `parsed` (`parsed = urlparse(url)`),
        `url`; for a plain name, that name."""
        if depth > MAX_DEPTH:
            return None
        if isinstance(node, ast.Call) and node.args and _name(node.func) in {*URL_PARSERS, "str"}:
            return self._url_owner(node.args[0], depth + 1)
        if isinstance(node, ast.Name):
            values = self.scopes[-1].assigned.get(node.id, [])
            if values and all(
                isinstance(v, ast.Call) and _name(v.func) in URL_PARSERS for v in values
            ):
                owners = {self._url_owner(value, depth + 1) for value in values}
                if len(owners) == 1 and None not in owners:
                    return owners.pop()
            return node.id
        return None

    # --- string building ---

    def _is_static(self, node: ast.AST, depth: int = 0) -> bool:
        """True if `node` is made only of constants, so it cannot carry input."""
        if depth > MAX_DEPTH:
            return False
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, ast.JoinedStr):
            return all(
                self._is_static(part.value, depth + 1)
                for part in node.values
                if isinstance(part, ast.FormattedValue)
            )
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add | ast.Mod):
            return self._is_static(node.left, depth + 1) and self._is_static(node.right, depth + 1)
        if isinstance(node, ast.Tuple | ast.List):
            return all(self._is_static(item, depth + 1) for item in node.elts)
        if isinstance(node, ast.IfExp):  # "AND active = 1" if only_active else ""
            return self._is_static(node.body, depth + 1) and self._is_static(node.orelse, depth + 1)
        if isinstance(node, ast.Name):
            values = self.scopes[-1].assigned.get(node.id)
            return bool(values) and all(self._is_static(v, depth + 1) for v in values)
        return False

    def _builds_string(self, node: ast.AST, depth: int = 0) -> bool:
        """True if `node` builds a string with values that may come from input."""
        if depth > MAX_DEPTH or self._is_static(node):
            return False
        if isinstance(node, ast.JoinedStr):
            return any(isinstance(part, ast.FormattedValue) for part in node.values)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return any(
                _is_constant(p) and isinstance(p.value, str) or self._builds_string(p, depth + 1)
                for p in (node.left, node.right)
            )
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            return isinstance(node.left, ast.Constant) and isinstance(node.left.value, str)
        if isinstance(node, ast.Call) and _name(node.func) == "format":
            receiver = node.func.value if isinstance(node.func, ast.Attribute) else None
            return isinstance(receiver, ast.Constant) and bool(node.args or node.keywords)
        if isinstance(node, ast.Name):
            values = self.scopes[-1].assigned.get(node.id, [])
            return any(self._builds_string(value, depth + 1) for value in values)
        return False

    # --- input from the web request ---

    def _from_request(self, node: ast.AST | None, depth: int = 0) -> bool:
        """True if `node` carries a value the client controls: part of the request
        (`request.args["f"]`, `request.files["doc"].filename`), a route parameter, or a
        variable assigned from one. A path or URL built from it keeps it; any other call is
        taken to check it."""
        if node is None or depth > MAX_DEPTH:
            return False
        if isinstance(node, ast.Name):
            scope = self.scopes[-1]
            if node.id in scope.checked:
                return False
            return node.id in scope.inputs or any(
                self._from_request(value, depth + 1) for value in scope.assigned.get(node.id, [])
            )
        if isinstance(node, ast.Attribute | ast.Subscript | ast.Call):
            if _reads_request(node):
                return True
        if isinstance(node, ast.Attribute):  # `upload.filename`, where upload is input
            return self._from_request(node.value, depth + 1)
        if isinstance(node, ast.Call):
            if _name(node.func) not in KEEPING_CALLS:
                return False
            parts = [*node.args, *(k.value for k in node.keywords)]
            if isinstance(node.func, ast.Attribute):
                parts.append(node.func.value)
            return any(self._from_request(part, depth + 1) for part in parts)
        if isinstance(node, ast.JoinedStr):
            return any(
                self._from_request(part.value, depth + 1)
                for part in node.values
                if isinstance(part, ast.FormattedValue)
            )
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add | ast.Div | ast.Mod):
            return self._from_request(node.left, depth + 1) or self._from_request(
                node.right, depth + 1
            )
        if isinstance(node, ast.IfExp):
            return self._from_request(node.body, depth + 1) or self._from_request(
                node.orelse, depth + 1
            )
        return False

    def _fixed_url(self, node: ast.AST, depth: int = 0) -> bool:
        """`_fixed_host`, also through variables: `url = f"https://api.example.com/{id}"`."""
        if isinstance(node, ast.Name) and depth <= MAX_DEPTH:
            values = self.scopes[-1].assigned.get(node.id)
            return bool(values) and all(self._fixed_url(value, depth + 1) for value in values)
        return _fixed_host(node)

    # --- CSRF protection turned off ---

    def _check_csrf_exempt(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
        for decorator in node.decorator_list:
            names = [decorator]
            if isinstance(decorator, ast.Call):  # `@method_decorator(csrf_exempt, ...)`
                names = [decorator.func, *decorator.args]
            if any(_name(name) == "csrf_exempt" for name in names):
                self._report_csrf_off(decorator)

    def _in_non_production_file(self) -> bool:
        """The file or the class around the node is for tests or local development."""
        places = [*(p.casefold() for p in self.path.parts[-3:]), *map(str.casefold, self.classes)]
        return any(word in place for place in places for word in NON_PRODUCTION_WORDS)

    def _report_csrf_off(self, node: ast.AST) -> None:
        """Turning CSRF off for tests or local development is normal: those are skipped."""
        if not self._in_non_production_file():
            self._report(CSRF_RULE, node)

    def _opens_input_path(self, node: ast.Call, name: str, owner: str) -> bool:
        first = node.args[0] if node.args else _keyword(node, "path")
        if name in FILE_FUNCTIONS.get(owner, ()) and (owner or isinstance(node.func, ast.Name)):
            return self._from_request(first)
        if isinstance(node.func, ast.Attribute):
            if name in PATH_METHODS:  # `(UPLOADS / name).read_text()`
                receiver = node.func.value
                return isinstance(receiver, ast.BinOp | ast.Call) and self._from_request(receiver)
            if name == "save":  # `upload.save(os.path.join(UPLOADS, upload.filename))`
                return self._from_request(node.func.value) and self._from_request(first)
        return False

    # --- rules ---

    def visit_Call(self, node: ast.Call) -> None:
        self.generic_visit(node)
        name, owner = _name(node.func), _owner(node.func)
        first = node.args[0] if node.args else None

        if self._opens_input_path(node, name, owner):
            self._report(PATH_RULE, node)

        # `app.config.update(WTF_CSRF_ENABLED=False)`
        if any(k.arg in CSRF_SETTINGS and _is_constant(k.value, False) for k in node.keywords):
            self._report_csrf_off(node)

        url = _url_argument(node, name, owner)
        if url is not None and not self._fixed_url(url) and self._from_request(url):
            self._report(SSRF_RULE, node)

        if name in SQL_METHODS and isinstance(node.func, ast.Attribute) and first is not None:
            query = first
            if isinstance(query, ast.Call) and _name(query.func) in SQL_WRAPPERS and query.args:
                query = query.args[0]
            if self._builds_string(query):
                self._report(SQL_RULE, node)

        elif name in {"eval", "exec"} and isinstance(node.func, ast.Name) and first is not None:
            if not _is_constant(first):
                self._report(EVAL_RULE, node)

        elif name in SUBPROCESS_FUNCTIONS and owner in {"subprocess", ""}:
            command = first if first is not None else _keyword(node, "args")
            shell = _keyword(node, "shell")
            if shell is not None and not _is_constant(shell, False) and command is not None:
                if not _is_constant_command(command):
                    self._report(SHELL_RULE, node)

        elif name in SHELL_FUNCTIONS and owner == "os" and first is not None:
            if not _is_constant_command(first):
                self._report(SHELL_RULE, node)

        if (
            name == "run"
            and self.uses_flask
            and owner not in OTHER_RUNNERS
            and _is_on(_keyword(node, "debug"))
        ):
            if not self._in_non_production_file():
                self._report(DEBUG_RULE, node)

        if _is_constant(_keyword(node, "verify"), False) and name in HTTP_FUNCTIONS:
            self._report(TLS_RULE, node)
        elif name == "_create_unverified_context" and owner == "ssl":
            self._report(TLS_RULE, node)

        if name in LOG_METHODS and isinstance(node.func, ast.Attribute):
            if _is_logger(node.func.value) and any(
                _shown_secret(arg) for arg in [*node.args, *(k.value for k in node.keywords)]
            ):
                self._report(LOG_SECRET_RULE, node)

        if name in RESPONSE_CALLS and _has_traceback(node):
            self._report(TRACEBACK_RULE, node)

        if name in {"loads", "load", "Unpickler"} and owner in PICKLE_MODULES:
            self._report(DESERIALIZATION_RULE, node)
        elif name in {"unsafe_load", "unsafe_load_all"} and owner == "yaml":
            self._report(DESERIALIZATION_RULE, node)
        elif name in {"load", "load_all"} and owner == "yaml":
            # A custom loader cannot be judged, so only a missing or a known unsafe one counts.
            loader = _keyword(node, "Loader") or (node.args[1] if len(node.args) > 1 else None)
            if loader is None or _name(loader) in UNSAFE_LOADERS:
                self._report(DESERIALIZATION_RULE, node)

    def visit_Return(self, node: ast.Return) -> None:
        self.generic_visit(node)
        if node.value is not None and _error_status(node.value) and _has_traceback(node.value):
            self._report(TRACEBACK_RULE, node)

    def visit_Module(self, node: ast.Module) -> None:
        self.uses_flask = _imports_flask(node)
        self.generic_visit(node)
        if not _is_production_settings(self.path):
            return
        for statement in node.body:
            if isinstance(statement, ast.Assign) and _is_constant(statement.value, True):
                if any(isinstance(t, ast.Name) and t.id == "DEBUG" for t in statement.targets):
                    self._report(DEBUG_RULE, statement)

    def _report(self, rule: Rule, node: ast.AST) -> None:
        line = getattr(node, "lineno", 1)
        # `return jsonify(traceback.format_exc()), 500` matches twice: report it once.
        if not any(f.rule_id == rule.rule_id and f.line == line for f in self.findings):
            self.findings.append(rule.finding(self.path, line))


def _leaves(statements: list[ast.stmt]) -> bool:
    """The block ends the function: `return`, `raise` or `abort(...)` as its last statement."""
    if not statements:
        return False
    last = statements[-1]
    if isinstance(last, ast.Return | ast.Raise):
        return True
    return (
        isinstance(last, ast.Expr)
        and isinstance(last.value, ast.Call)
        and _name(last.value.func) in LEAVING_CALLS
    )


def _is_production_settings(path: Path) -> bool:
    """`settings.py`, `prod.py`, `config/production.py`... but not dev or test settings."""
    parts = [part.casefold() for part in path.parts[-3:]]
    name = path.stem.casefold()
    looks_like_settings = any(
        word in name for word in ("settings", "config", "prod", "production", "base")
    ) or any(part in {"settings", "config"} for part in parts[:-1])
    if not looks_like_settings:
        return False
    return not any(word in part for part in parts for word in DEV_SETTINGS_WORDS)


class PythonRulesDetector(Detector):
    name = DETECTOR_NAME
    extensions = PYTHON_EXTENSIONS

    def scan(self, source: SourceFile) -> list[Finding]:
        tree = source.python_ast
        if tree is None:
            return []  # not Python, or a syntax error: skipped silently
        visitor = _Visitor(source.path)
        try:
            visitor.visit(tree)
        except RecursionError:
            return []
        return sorted(visitor.findings, key=lambda f: (f.line, f.rule_id))
