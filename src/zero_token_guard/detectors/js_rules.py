"""JavaScript/TypeScript vulnerability rules (issue #19).

There is no JS parser in the standard library, so this detector uses a small lexer plus
careful regular expressions. The lexer finds comments, strings, template literals and regex
literals, which gives two views of the file with the same offsets:
- `code`: comments and the inside of strings blanked, to find real calls and assignments
  (`// eval(x)` and `"eval("` are never matched);
- `text`: only comments blanked, to read the argument of a call.

Rules (`.js .jsx .ts .tsx .mjs .cjs`):
- ZTG-JS-001 `eval(...)` / `new Function(...)` on anything but a string literal.
- ZTG-JS-002 HTML built from variables: `innerHTML`/`outerHTML` assignments,
  `insertAdjacentHTML`, `document.write`, React `dangerouslySetInnerHTML`. Values passed
  through a sanitizer (`DOMPurify.sanitize(...)`) are not reported.
- ZTG-JS-003 `child_process` `exec`/`execSync` with a template string or `+` concatenation.
- ZTG-JS-004 SQL written in a template literal with `${...}` (tagged templates such as
  sql`...` are parameterized by the driver and not reported).
- ZTG-JS-005 TLS checks off: `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`.
- ZTG-JS-006 A password, token or key passed to `console.log` or a logger
  (`logger.info(...)`).
- ZTG-JS-007 An error's stack trace sent in an HTTP response (`res.send(err.stack)`,
  `res.status(500).json({ stack: err.stack })`).
- ZTG-JS-008 A file sent, read, written or deleted at a path taken from the request
  (`res.sendFile(req.query.file)`, `fs.readFile(path.join(dir, req.params.name))`), also
  through a variable declared from it. `{ root: folder }` and `path.basename` count as checks.
- ZTG-JS-009 A URL taken from the request fetched by the server (`fetch`, `axios`, `got`,
  `http.get`), unless the scheme and host are written in the code.

Known limits of the approach:
- Values are not followed through variables: `const q = \\`SELECT ${id}\\`; db.query(q)` is
  caught (the template itself is SQL), but `exec(cmd)` with `cmd` built elsewhere is not.
- Telling a regex literal from a division uses the previous character, as most simple
  lexers do; unusual code (a regex right after `)`) can confuse it for the rest of a line.
- Nested template literals inside `${...}` are followed one level deep.
- JSX text is treated as code, so a word such as `eval(` inside JSX text could match.
"""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass

from zero_token_guard.detectors.base import Detector, SourceFile
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.rules import Rule, register

DETECTOR_NAME = "javascript"
JS_EXTENSIONS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})


def _register(rule_id, title, cwe, owasp, fix_hint, cheat_sheet) -> Rule:
    return register(
        Rule(rule_id, title, Severity.HIGH, cwe, owasp, fix_hint, cheat_sheet, DETECTOR_NAME)
    )


EVAL_RULE = _register(
    "ZTG-JS-001",
    "Code injection with eval/Function",
    "CWE-95",
    "A05",
    "parse data with JSON.parse or map the input to allowed functions; never run strings",
    "Injection_Prevention_Cheat_Sheet",
)
XSS_RULE = _register(
    "ZTG-JS-002",
    "Cross-site scripting (HTML from variables)",
    "CWE-79",
    "A05",
    "set textContent instead, or sanitize with DOMPurify.sanitize() before inserting HTML",
    "DOM_based_XSS_Prevention_Cheat_Sheet",
)
EXEC_RULE = _register(
    "ZTG-JS-003",
    "OS command injection",
    "CWE-78",
    "A05",
    "use execFile or spawn with an array of arguments instead of exec with a built string",
    "OS_Command_Injection_Defense_Cheat_Sheet",
)
SQL_RULE = _register(
    "ZTG-JS-004",
    "SQL injection (template string)",
    "CWE-89",
    "A05",
    "use placeholders, e.g. db.query('... WHERE id = $1', [id]), or the driver's sql`` tag",
    "SQL_Injection_Prevention_Cheat_Sheet",
)
TLS_RULE = _register(
    "ZTG-JS-005",
    "TLS certificate verification disabled",
    "CWE-295",
    "A07",
    "keep rejectUnauthorized: true; pass a private CA with the ca option instead",
    "Transport_Layer_Security_Cheat_Sheet",
)
LOG_SECRET_RULE = _register(
    "ZTG-JS-006",
    "Secret written to a log",
    "CWE-532",
    "A09",
    "log that the value was used, never the value itself; mask it if it must be identified",
    "Logging_Cheat_Sheet",
)
PATH_RULE = _register(
    "ZTG-JS-008",
    "Path traversal",
    "CWE-22",
    "A01",
    "serve files from a fixed folder with res.sendFile(name, { root: folder }), or keep only "
    "path.basename(name)",
    "Input_Validation_Cheat_Sheet",
)
SSRF_RULE = _register(
    "ZTG-JS-009",
    "Server-side request forgery",
    "CWE-918",
    "A01",
    "never fetch a URL taken from the request; keep a fixed base URL or check the host "
    "against a list of allowed hosts",
    "Server_Side_Request_Forgery_Prevention_Cheat_Sheet",
)
STACK_RULE = _register(
    "ZTG-JS-007",
    "Error details sent to the client",
    "CWE-209",
    "A10",
    "log err.stack on the server and answer with a generic message and an error ID",
    "Error_Handling_Cheat_Sheet",
)


# --- lexer ------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Token:
    kind: str  # "comment", "string", "template" or "regex"
    start: int
    end: int  # exclusive


#: After these characters a `/` starts a regex literal, not a division.
REGEX_AFTER = set("(,=:[!&|?{};+-*%<>~^")
REGEX_AFTER_WORDS = ("return", "typeof", "case", "do", "else", "in", "of", "void", "yield")
TOKEN_START = re.compile(r"[/'\"`]")


def tokenize(text: str) -> list[Token]:
    tokens: list[Token] = []
    i, n = 0, len(text)
    last = ""  # last significant character outside comments
    word_end = 0
    while i < n:
        char = text[i]
        pair = text[i : i + 2]
        if pair == "//":
            end = text.find("\n", i)
            end = n if end < 0 else end
            tokens.append(Token("comment", i, end))
            i = end
        elif pair == "/*":
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            tokens.append(Token("comment", i, end))
            i = end
        elif char in "'\"":
            end = _string_end(text, i, char)
            tokens.append(Token("string", i, end))
            i, last = end, char
        elif char == "`":
            end = _template_end(text, i)
            tokens.append(Token("template", i, end))
            i, last = end, char
        elif char == "/" and _regex_allowed(text, last, word_end, i):
            end = _regex_end(text, i)
            tokens.append(Token("regex", i, end))
            i, last = end, "/"
        elif char == "/":  # a division
            i, last = i + 1, "/"
        else:
            # Jump to the next character that can start a token, remembering the last
            # significant character before it (needed to tell a regex from a division).
            match = TOKEN_START.search(text, i)
            stop = match.start() if match else n
            segment = text[i:stop].rstrip()
            if segment:
                last = segment[-1]
                if last.isalnum() or last in "_$":
                    word_end = i + len(segment)
            i = stop
    return tokens


def _regex_allowed(text: str, last: str, word_end: int, i: int) -> bool:
    if last == "" or last in REGEX_AFTER:
        return True
    if last.isalnum() or last in "_$":
        start = word_end
        while start > 0 and (text[start - 1].isalnum() or text[start - 1] in "_$"):
            start -= 1
        return text[start:word_end] in REGEX_AFTER_WORDS
    return False


def _string_end(text: str, i: int, quote: str) -> int:
    j = i + 1
    while j < len(text):
        if text[j] == "\\":
            j += 2
            continue
        if text[j] == quote or text[j] == "\n":
            return j + 1
        j += 1
    return len(text)


def _template_end(text: str, i: int) -> int:
    j, depth = i + 1, 0
    while j < len(text):
        char = text[j]
        if char == "\\":
            j += 2
            continue
        if depth == 0:
            if char == "`":
                return j + 1
            if text[j : j + 2] == "${":
                depth, j = 1, j + 2
                continue
        else:
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
            elif char in "'\"":
                j = _string_end(text, j, char)
                continue
            elif char == "`":
                j = _template_end(text, j)
                continue
        j += 1
    return len(text)


def _regex_end(text: str, i: int) -> int:
    j, in_class = i + 1, False
    while j < len(text) and text[j] != "\n":
        char = text[j]
        if char == "\\":
            j += 2
            continue
        if char == "[":
            in_class = True
        elif char == "]":
            in_class = False
        elif char == "/" and not in_class:
            j += 1
            while j < len(text) and (text[j].isalpha()):
                j += 1  # flags
            return j
        j += 1
    return j


def _blank(text: str, spans: list[tuple[int, int]]) -> str:
    """Replace each span with spaces, keeping newlines so offsets and lines stay put."""
    chars = list(text)
    for start, end in spans:
        for k in range(start, min(end, len(chars))):
            if chars[k] != "\n":
                chars[k] = " "
    return "".join(chars)


@dataclass
class Views:
    text: str  # comments blanked
    code: str  # comments and string contents blanked
    tokens: list[Token]
    _starts: dict[int, Token] | None = None

    @classmethod
    def of(cls, source: str) -> Views:
        tokens = tokenize(source)
        comments = [(t.start, t.end) for t in tokens if t.kind == "comment"]
        text = _blank(source, comments)
        inner = [(t.start + 1, t.end - 1) for t in tokens if t.kind != "comment"]
        return cls(text, _blank(text, inner), tokens)

    def literal_at(self, position: int) -> Token | None:
        """The string/template token starting at `position`, if any."""
        token = self.starts.get(position)
        return token if token is not None and token.kind in {"string", "template"} else None

    @property
    def starts(self) -> dict[int, Token]:
        if self._starts is None:
            self._starts = {token.start: token for token in self.tokens}
        return self._starts


# --- argument helpers -------------------------------------------------------------------------


def _skip_space(text: str, i: int) -> int:
    while i < len(text) and text[i].isspace():
        i += 1
    return i


def _plain_literal(views: Views, i: int) -> int | None:
    """If a constant literal (string, or template without `${`) starts at `i`, the position
    after it; otherwise None."""
    i = _skip_space(views.text, i)
    token = views.literal_at(i)
    if token is None:
        return None
    if token.kind == "template" and "${" in views.text[token.start : token.end]:
        return None
    return token.end


def _is_constant_value(views: Views, i: int, stops: str) -> bool:
    """True if the value starting at `i` is one plain literal followed by one of `stops`."""
    end = _plain_literal(views, i)
    if end is None:
        return False
    end = _skip_space(views.text, end)
    return end >= len(views.text) or views.text[end] in stops


def _built_string(views: Views, i: int) -> bool:
    """True if the value at `i` is a template with `${` or a literal joined with `+`."""
    i = _skip_space(views.text, i)
    token = views.literal_at(i)
    if token is None:
        return False
    if token.kind == "template" and "${" in views.text[token.start : token.end]:
        return True
    after = _skip_space(views.text, token.end)
    return views.text[after : after + 1] == "+"


def _argument_after_comma(views: Views, i: int) -> int | None:
    """Position of the second argument of the call whose `(` is at `i - 1`."""
    depth = 0
    for j in range(i, len(views.code)):
        char = views.code[j]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                return None
            depth -= 1
        elif char == "," and depth == 0:
            return j + 1
    return None


# --- rules ------------------------------------------------------------------------------------

EVAL_CALL = re.compile(r"(?<![\w$.])(?:eval|new\s+Function)\s*\(")
HTML_ASSIGN = re.compile(r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)")
HTML_CALL = re.compile(r"(?:\bdocument\s*\.\s*write(?:ln)?|\.insertAdjacentHTML)\s*\(")
DANGEROUS_HTML = re.compile(r"dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:")
SANITIZED = re.compile(r"^\s*(?:[\w$.]*\.)?sanitize\w*\s*\(|^\s*DOMPurify\b", re.IGNORECASE)
CHILD_PROCESS_IMPORT = re.compile(
    r"""(?:(?:const|let|var)\s+(?P<alias>[\w$]+)\s*=\s*require\(\s*['"](?:node:)?child_process['"]\s*\)"""
    r"""|import\s+(?:\*\s+as\s+)?(?P<alias2>[\w$]+)\s+from\s+['"](?:node:)?child_process['"]"""
    r"""|(?P<destructured>\{[^}]*\})\s*=\s*require\(\s*['"](?:node:)?child_process['"]\s*\)"""
    r"""|import\s*(?P<named>\{[^}]*\})\s*from\s+['"](?:node:)?child_process['"])"""
)
DIRECT_REQUIRE_EXEC = re.compile(
    r"""require\(\s*['"](?:node:)?child_process['"]\s*\)\s*\.\s*exec(?:Sync)?\s*\("""
)
SQL_START = re.compile(
    r"^\s*(?:SELECT\b[\s\S]*\bFROM\b|INSERT\s+INTO\b|UPDATE\b[\s\S]*\bSET\b|DELETE\s+FROM\b"
    r"|REPLACE\s+INTO\b|MERGE\s+INTO\b|DROP\s+(?:TABLE|DATABASE)\b|ALTER\s+TABLE\b"
    r"|CREATE\s+TABLE\b|WITH\s+\w+\s+AS\s*\()",
    re.IGNORECASE,
)
TLS_OFF = re.compile(
    r"\brejectUnauthorized\s*:\s*false\b"
    r"|NODE_TLS_REJECT_UNAUTHORIZED['\"]?\s*\]?\s*=\s*['\"]?0\b"
    r"|NODE_TLS_REJECT_UNAUTHORIZED=0"
)

#: `console.log(`, `logger.info(`, `this.logger.warn(`, `log.error(`.
LOG_CALL = re.compile(
    r"(?<![\w$])(?:console|[\w$]*[lL]ogger|log|LOG|_log)\s*\.\s*"
    r"(?:log|info|warn|warning|error|debug|trace|fatal|verbose)\s*\("
)
# Correccion - Poll: acepta cadenas como res.status(...).type(...).send(...) en varias lineas
#: `res.send(`, `res.status(500).json(`, `response.end(`, `reply.send(`, and longer chains
#: over several lines: `res.status(code)\n  .type('text/plain')\n  .send(`.
RESPONSE_CALL = re.compile(
    r"(?<![\w$.])(?:res|response|reply)\s*"
    r"(?:\.\s*(?:status|code|type|contentType|set|header|setHeader|append|vary)"
    r"\s*\([^()]*\)\s*)*"
    r"\.\s*(?:send|json|jsonp|end|write)\s*\("
)
#: A member chain such as `req.body.password`, not followed by a call.
CHAIN = re.compile(r"(?<![\w$.])[A-Za-z_$][\w$]*(?:\s*\??\.\s*[A-Za-z_$][\w$]*)*(?![\w$])")
#: The last word of a name that holds a secret: `password`, `accessToken`, `API_KEY`.
SECRET_WORDS = frozenset(
    {"password", "passwd", "pwd", "passphrase", "secret", "token", "apikey", "credential",
     "credentials"}
)  # fmt: skip
SECRET_PAIRS = frozenset({("api", "key"), ("secret", "key"), ("private", "key"), ("access", "key")})
WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


def is_secret_name(name: str) -> bool:
    """`password`, `accessToken`, `API_KEY`: yes. `passwordHash`, `tokenCount`: no."""
    words = [w.casefold() for w in WORD.findall(name)]
    if not words:
        return False
    return words[-1] in SECRET_WORDS or tuple(words[-2:]) in SECRET_PAIRS


def _call_arguments(views: Views, i: int) -> tuple[int, int] | None:
    """The span of the arguments of the call whose `(` is at `i - 1`."""
    depth = 0
    for j in range(i, len(views.code)):
        char = views.code[j]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                return i, j
            depth -= 1
    return None


def _with_templates(views: Views, start: int, end: int) -> str:
    """The code between `start` and `end`, with the `${...}` parts of templates put back."""
    chars = list(views.code[start:end])
    for token in views.tokens:
        if token.kind == "template" and start <= token.start and token.end <= end:
            body = views.text[token.start : token.end]
            k = 0
            while (k := body.find("${", k)) != -1:
                close = body.find("}", k)
                close = len(body) - 1 if close == -1 else close
                for m in range(k + 2, close):
                    chars[token.start - start + m] = body[m]
                k = close
    return "".join(chars)


def _top_level_code(views: Views, start: int, end: int) -> str:
    """The arguments as code, with the inside of nested calls blanked: `mask(token)` and
    `token.slice(0, 4)` hide the value. `${...}` parts of templates are kept."""
    code = _with_templates(views, start, end)
    out, depth, previous = [], 0, ""
    for char in code:
        if char == "(" and depth == 0 and (previous.isalnum() or previous in "_$"):
            depth = 1
            out.append(" ")
        elif depth:
            depth += {"(": 1, ")": -1}.get(char, 0)
            out.append("\n" if char == "\n" else " ")
        else:
            out.append(char)
        if not char.isspace():
            previous = char
    return "".join(out)


def _shows_secret(views: Views, start: int, end: int) -> bool:
    code = _top_level_code(views, start, end)
    for match in CHAIN.finditer(code):
        after = code[match.end() :].lstrip()
        if after.startswith(":"):
            continue  # an object key: `{ password: "..." }` names it, the value decides
        last = re.split(r"\s*\??\.\s*", match.group(0))[-1]
        if is_secret_name(last):
            return True
    return False


def _sends_stack(views: Views, start: int, end: int) -> bool:
    code = _top_level_code(views, start, end)
    return any(
        re.split(r"\s*\??\.\s*", m.group(0))[-1] == "stack" and "." in m.group(0)
        for m in CHAIN.finditer(code)
    )


#: Parts of an Express-style request that the client controls.
REQUEST_INPUT = re.compile(
    r"(?<![\w$.])(?:req|request)\s*\.\s*(?:query|params|body|files?|cookies)\b"
)
#: `const name = <value>` and `const { a, b: c } = <value>`, up to the end of the statement.
DECLARATION = re.compile(
    r"\b(?:const|let|var)\s+(?:(?P<name>[\w$]+)|\{(?P<names>[^}]*)\})\s*=\s*(?P<value>[^;\n]+)"
)
#: Calls that check or reduce a path, so the result is no longer the client's raw input.
PATH_CHECK = re.compile(r"\bbasename\s*\(|\bsanitize\w*\s*\(", re.IGNORECASE)
#: Express and `fs` functions that send, read, write or delete the file at the path they get.
FILE_CALL = re.compile(
    r"(?<![\w$.])(?:(?:res|response)\s*\.\s*(?:sendFile|download)"
    r"|(?:fs|fsp|fsPromises)(?:\s*\.\s*promises)?\s*\.\s*(?:readFile|readFileSync|createReadStream"
    r"|writeFile|writeFileSync|createWriteStream|appendFile|appendFileSync|unlink|unlinkSync"
    r"|rm|rmSync|readdir|readdirSync))\s*\("
)
#: `{ root: folder }`: Express then refuses paths that leave the folder.
ROOT_OPTION = re.compile(r"\broot\s*:")
#: HTTP clients that fetch the URL in their first argument.
FETCH_CALL = re.compile(
    r"(?<![\w$.])(?:fetch|axios(?:\s*\.\s*(?:get|post|put|patch|delete|head|request))?"
    r"|got(?:\s*\.\s*(?:get|post|put|patch|delete|head))?|https?\s*\.\s*(?:get|request))\s*\("
)
#: A URL whose scheme and host are written in the code: only the path can change.
FIXED_HOST = re.compile(r"""^\s*['"`][a-z][a-z0-9+.\-]*://[^/'"`$]+/""", re.IGNORECASE)


def _first_argument(views: Views, start: int, end: int) -> int:
    """Where the first argument of a call ends (its top-level comma, or `end`)."""
    depth = 0
    for j in range(start, end):
        char = views.code[j]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and depth == 0:
            return j
    return end


def _blank_brackets(code: str) -> str:
    """`FILES[req.params.id]`: a value used as a key picks from a fixed set, so it is blanked."""
    out, depth = [], 0
    for char in code:
        if char == "[":
            depth += 1
        elif char == "]" and depth:
            depth -= 1
            out.append(" ")
            continue
        out.append(" " if depth and char != "\n" else char)
    return "".join(out)


def _input_names(views: Views) -> set[str]:
    """Variables declared from request input anywhere in the file: `const file =
    req.query.file`, `const { name } = req.body`. A checked value (`path.basename(...)`) is
    not input any more."""
    names: set[str] = set()
    for match in DECLARATION.finditer(_with_templates(views, 0, len(views.code))):
        value = _blank_brackets(match.group("value"))
        if not REQUEST_INPUT.search(value) or PATH_CHECK.search(value):
            continue
        if FIXED_HOST.match(views.text[match.start("value") : match.end("value")]):
            continue  # `https://api.example.com/users/${req.params.id}`: only the path changes
        if match.group("name"):
            names.add(match.group("name"))
        for part in (match.group("names") or "").split(","):
            local = part.split(":")[-1].split("=")[0].strip()
            if re.fullmatch(r"[\w$]+", local):
                names.add(local)
    return names


#: `.test(` of a regex: `ID_PATTERN.test(id)`, `/^[a-z]+$/.test(req.params.id)`.
REGEX_TEST = re.compile(r"\.\s*test\s*\(")
#: `const ID_PATTERN = ` right before a regex literal.
REGEX_DECLARATION = re.compile(r"\b(?:const|let|var)\s+([\w$]+)\s*=\s*$")
#: Escapes that cannot match `.`, `/` or `\` in an allow-list: digits, word characters, `-`.
SAFE_ESCAPES = re.compile(r"\\[dw_\-]")


def _is_path_safe_allow_list(literal: str) -> bool:
    """`/^[A-Za-z0-9_-]+$/`: anchored at both ends, and no `.`, `/`, `\\` or negated class,
    so a value that passes cannot leave a folder."""
    body = literal[1 : literal.rfind("/")]
    if len(body) < 2 or not (body.startswith("^") and body.endswith("$")):
        return False
    inner = SAFE_ESCAPES.sub("", body[1:-1])
    return not re.search(r"[./\\]|\[\^", inner)


def _checked_values(views: Views) -> set[str]:
    """Values tested against such an allow-list anywhere in the file, without spaces:
    `id` in `if (!ID_PATTERN.test(id)) return ...`, or `req.params.id`."""
    regexes = {t.end: t for t in views.tokens if t.kind == "regex"}
    safe_names = set()
    for token in regexes.values():
        if _is_path_safe_allow_list(views.text[token.start : token.end]):
            declared = REGEX_DECLARATION.search(views.code[: token.start])
            if declared:
                safe_names.add(declared.group(1))
    checked = set()
    for match in REGEX_TEST.finditer(views.code):
        before = views.code[: match.start()].rstrip()
        token = regexes.get(len(before))  # a regex token ends after its flags
        name = None if token else re.search(r"(?<![\w$.])([\w$]+)$", before)
        safe = (
            token is not None and _is_path_safe_allow_list(views.text[token.start : token.end])
        ) or (name is not None and name.group(1) in safe_names)
        span = _call_arguments(views, match.end())
        if safe and span:
            checked.add(re.sub(r"\s+", "", views.code[span[0] : span[1]]))
    return checked


#: The host of a URL value: `url.hostname`, `new URL(req.query.url).host`, `u.origin`.
_HOST_OF = (
    r"(?P<value>new\s+URL\s*\([^;{}]*?\)|[\w$]+(?:\s*\.\s*[\w$]+)*)"
    r"\s*\.\s*(?:hostname|host|origin)"
)
#: `return` or `throw` right after the condition, with or without braces.
_LEAVES = r"\)\s*\{?\s*(?:return|throw)\b"
#: `if (!ALLOWED.has(url.hostname)) return ...`: the branch for a host outside the list leaves.
HOST_NOT_IN_LIST = re.compile(
    rf"\bif\s*\(\s*!\s*[\w$.]+\s*\.\s*(?:has|includes)\s*\(\s*{_HOST_OF}\s*\)\s*{_LEAVES}"
)
#: `if (url.hostname !== 'api.example.com') throw ...` (or `!=`, or a constant name).
HOST_NOT_EQUAL = re.compile(
    rf"""\bif\s*\(\s*{_HOST_OF}\s*!==?\s*(?:'[^']*'|"[^"]*"|[\w$.]+)\s*{_LEAVES}"""
)
#: `const u = new URL(target)`: the value whose host `u.hostname` is.
URL_DECLARATION = re.compile(
    r"\b(?:const|let|var)\s+([\w$]+)\s*=\s*new\s+URL\s*\(\s*(?P<inner>[^;\n]*?)\s*\)\s*[;\n]"
)


def _checked_hosts(views: Views) -> list[tuple[int, str]]:
    """URL values whose host is checked against an allow-list, with where the check is:
    `url` in `if (!ALLOWED.has(url.hostname)) return ...` (#187). Only a branch that leaves
    (`return`, `throw`) counts: a check that only logs protects nothing."""
    parsed = {m.group(1): m.group("inner") for m in URL_DECLARATION.finditer(views.code)}
    checked: list[tuple[int, str]] = []
    for pattern in (HOST_NOT_IN_LIST, HOST_NOT_EQUAL):
        for match in pattern.finditer(views.code):
            value = re.sub(r"\s+", "", match.group("value"))
            values = [value]
            inner = re.fullmatch(r"newURL\((.*)\)", value)
            if inner:  # `new URL(req.query.url).hostname`: the URL inside is checked
                values = [inner.group(1)]
            elif value in parsed:  # `u.hostname` with `const u = new URL(target)`
                values.append(re.sub(r"\s+", "", parsed[value]))
            for item in values:
                checked.append((match.start(), item))
                wrapped = re.fullmatch(r"String\((.*)\)", item)
                if wrapped:  # `new URL(String(req.query.url))`
                    checked.append((match.start(), wrapped.group(1)))
    return checked


# A value already tested against an anchored allow-list is not input any more (#106).
def _carries_input(code: str, names: set[str], checked: set[str] = frozenset()) -> bool:
    """True if `code` holds request input, directly or through a variable from
    `_input_names`, outside of `[...]` keys. Values in `checked` (`_checked_values`) are
    not input any more."""
    code = _blank_brackets(code)
    for value in checked:
        pattern = r"\s*\.\s*".join(re.escape(part) for part in value.split("."))
        code = re.sub(rf"(?<![\w$.]){pattern}(?![\w$])", " ", code)
    if REQUEST_INPUT.search(code):
        return True
    return any(re.search(rf"(?<![\w$.]){re.escape(n)}(?![\w$])", code) for n in names - checked)


class JavaScriptRulesDetector(Detector):
    name = DETECTOR_NAME
    extensions = JS_EXTENSIONS

    def scan(self, source: SourceFile) -> list[Finding]:
        views = Views.of(source.text)
        line_starts = [0] + [m.end() for m in re.finditer("\n", source.text)]
        findings: list[Finding] = []

        def report(rule: Rule, offset: int) -> None:
            line = bisect.bisect_right(line_starts, offset)
            if not any(f.rule_id == rule.rule_id and f.line == line for f in findings):
                findings.append(rule.finding(source.path, line))

        code, text = views.code, views.text

        for match in EVAL_CALL.finditer(code):
            if not _is_constant_value(views, match.end(), ")"):
                report(EVAL_RULE, match.start())

        for match in HTML_ASSIGN.finditer(code):
            value = match.end()
            if not _is_constant_value(views, value, ";\n}),") and not _sanitized(text, value):
                report(XSS_RULE, match.start())
        for match in HTML_CALL.finditer(code):
            value = match.end()
            if "insertAdjacentHTML" in match.group(0):
                value = _argument_after_comma(views, match.end())
                if value is None:
                    continue
            if not _is_constant_value(views, value, "),") and not _sanitized(text, value):
                report(XSS_RULE, match.start())
        for match in DANGEROUS_HTML.finditer(code):
            if not _is_constant_value(views, match.end(), "}") and not _sanitized(
                text, match.end()
            ):
                report(XSS_RULE, match.start())

        for call in _child_process_calls(text, code):
            if _built_string(views, call.end()):
                report(EXEC_RULE, call.start())

        for token in views.tokens:
            if token.kind != "template":
                continue
            body = text[token.start + 1 : token.end - 1]
            tagged = token.start > 0 and (
                text[token.start - 1].isalnum() or text[token.start - 1] in "_$)]."
            )
            if "${" in body and not tagged and _looks_like_sql(body):
                report(SQL_RULE, token.start)

        for match in TLS_OFF.finditer(text):
            report(TLS_RULE, match.start())

        for match in LOG_CALL.finditer(code):
            span = _call_arguments(views, match.end())
            if span and _shows_secret(views, *span):
                report(LOG_SECRET_RULE, match.start())
        for match in RESPONSE_CALL.finditer(code):
            span = _call_arguments(views, match.end())
            if span and _sends_stack(views, *span):
                report(STACK_RULE, match.start())

        inputs: set[str] | None = None
        checked: set[str] | None = None
        for match in FILE_CALL.finditer(code):
            span = _call_arguments(views, match.end())
            if span is None:
                continue
            arguments = _with_templates(views, *span)
            if ROOT_OPTION.search(arguments) or PATH_CHECK.search(arguments):
                continue
            inputs = _input_names(views) if inputs is None else inputs
            checked = _checked_values(views) if checked is None else checked
            if _carries_input(arguments, inputs, checked):
                report(PATH_RULE, match.start())

        hosts: list[tuple[int, str]] | None = None
        for match in FETCH_CALL.finditer(code):
            span = _call_arguments(views, match.end())
            if span is None:
                continue
            start, end = span[0], _first_argument(views, *span)
            if FIXED_HOST.match(text[start:end]):
                continue
            inputs = _input_names(views) if inputs is None else inputs
            hosts = _checked_hosts(views) if hosts is None else hosts
            before = {value for at, value in hosts if at < match.start()}
            if _carries_input(_with_templates(views, start, end), inputs, before):
                report(SSRF_RULE, match.start())

        findings.sort(key=lambda f: (f.line, f.rule_id))
        return findings


#: Extra evidence required when the SQL keyword is not written in capitals, so prose such as
#: `Select an option from ${list}` is not taken for a query.
SQL_EVIDENCE = re.compile(r"\bwhere\b|=|\*|\bvalues\s*\(", re.IGNORECASE)


def _looks_like_sql(body: str) -> bool:
    match = SQL_START.match(body)
    if match is None:
        return False
    verb = match.group(0).split()[0]
    return verb.isupper() or bool(SQL_EVIDENCE.search(body))


def _sanitized(text: str, i: int) -> bool:
    return bool(SANITIZED.match(text[i : i + 200]))


def _child_process_calls(text: str, code: str) -> list[re.Match[str]]:
    """Calls of `exec` / `execSync` that come from `child_process` (imports are read in
    `text`, where module names are still visible; calls are found in `code`)."""
    owners: set[str] = {"child_process"}
    bare: set[str] = set()
    for match in CHILD_PROCESS_IMPORT.finditer(text):
        alias = match.group("alias") or match.group("alias2")
        if alias:
            owners.add(alias)
        names = match.group("destructured") or match.group("named") or ""
        for part in names.strip("{}").split(","):
            pieces = part.replace(":", " as ").split(" as ")
            original, local = pieces[0].strip(), pieces[-1].strip()
            if original in {"exec", "execSync"} and local:
                bare.add(local)
    patterns = []
    if owners:
        alternatives = "|".join(re.escape(o) for o in sorted(owners))
        patterns.append(rf"(?<![\w$.])(?:{alternatives})\s*\.\s*exec(?:Sync)?\s*\(")
    if bare:
        alternatives = "|".join(re.escape(b) for b in sorted(bare))
        patterns.append(rf"(?<![\w$.])(?:{alternatives})\s*\(")
    calls = list(re.finditer("|".join(patterns), code))
    # `require("child_process").exec(...)`: the module name is only visible in `text`.
    return calls + list(DIRECT_REQUIRE_EXEC.finditer(text))
