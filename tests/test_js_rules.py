"""JavaScript/TypeScript rules (issue #19). Examples per rule live in tests/rules/ (#21)."""

import io
import json
from pathlib import Path

import pytest

from zero_token_guard.detectors import JavaScriptRulesDetector, SourceFile, default_detectors
from zero_token_guard.detectors.js_rules import Views, tokenize
from zero_token_guard.hook import main
from zero_token_guard.rules import all_rules


def ids(code, name="app.js"):
    return [f.rule_id for f in JavaScriptRulesDetector().scan(SourceFile(Path(name), code))]


def test_enabled_by_default_for_js_and_ts():
    assert any(isinstance(d, JavaScriptRulesDetector) for d in default_detectors())
    for name in ["a.js", "a.jsx", "a.ts", "a.tsx", "a.mjs", "a.cjs", "A.JS"]:
        assert JavaScriptRulesDetector().handles(Path(name))
    assert not JavaScriptRulesDetector().handles(Path("a.py"))


def test_every_rule_has_full_metadata():
    rules = [rule for rule in all_rules() if rule.detector == "javascript"]
    assert [rule.rule_id for rule in rules] == [f"ZTG-JS-{n:03d}" for n in range(1, 10)]
    assert all(rule.problems() == [] for rule in rules)


# --- lexer ----------------------------------------------------------------------------------


def kinds(code):
    return [(t.kind, code[t.start : t.end]) for t in tokenize(code)]


def test_lexer_finds_comments_strings_templates_and_regexes():
    code = "a = 'x'; // c\nb = `t ${y + `n`} u`; /* d */ r = /\\/\\//g; q = a / b / c;"
    assert kinds(code) == [
        ("string", "'x'"),
        ("comment", "// c"),
        ("template", "`t ${y + `n`} u`"),
        ("comment", "/* d */"),
        ("regex", "/\\/\\//g"),
    ]


def test_urls_in_strings_are_not_comments():
    assert kinds('u = "http://x.org"; eval(u)') == [("string", '"http://x.org"')]


def test_regex_after_return_and_division_after_a_name():
    assert kinds("return /a'b/.test(s)") == [("regex", "/a'b/")]
    assert kinds("x = total / count / 2") == []


def test_views_keep_offsets():
    code = "eval(x) // eval(y)\ns = 'eval(z)'"
    views = Views.of(code)
    assert len(views.code) == len(views.text) == len(code)
    assert views.code.count("eval") == 1
    assert views.text.count("eval") == 2


# --- ZTG-JS-001 -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    ["eval(input)", "eval(`${a} + ${b}`)", "const f = new Function('a', body)", "eval ( x )"],
)
def test_eval_on_input(code):
    assert ids(code) == ["ZTG-JS-001"]


@pytest.mark.parametrize(
    "code",
    [
        "eval('1 + 1')",
        "eval(`2 * 3`)",
        "// eval(input)",
        "/* eval(input) */",
        "msg = 'eval(input)'",
        "model.eval(input)",
        "myeval(input)",
        "new FunctionCall(x)",
    ],
)
def test_eval_lookalikes(code):
    assert ids(code) == []


# --- ZTG-JS-002 -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "el.innerHTML = html;",
        "el.innerHTML += `<li>${item}</li>`;",
        "el.outerHTML = '<b>' + name + '</b>';",
        "el.insertAdjacentHTML('beforeend', row);",
        "document.write(message);",
        "<div dangerouslySetInnerHTML={{ __html: body }} />",
    ],
)
def test_html_from_variables(code):
    assert ids(code, "app.jsx") == ["ZTG-JS-002"]


@pytest.mark.parametrize(
    "code",
    [
        "el.innerHTML = '';",
        "el.innerHTML = '<p>Loading</p>';",
        "el.innerHTML = `<p>static</p>`;",
        "el.innerHTML = DOMPurify.sanitize(html);",
        "el.innerHTML = purify.sanitize(html);",
        "if (el.innerHTML === html) {}",
        "el.textContent = html;",
        "el.insertAdjacentHTML('beforeend', '<hr>');",
        "<div dangerouslySetInnerHTML={{ __html: '<br>' }} />",
    ],
)
def test_safe_html(code):
    assert ids(code, "app.jsx") == []


# --- ZTG-JS-003 -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "const cp = require('child_process');\ncp.exec(`ls ${dir}`);",
        "const { exec } = require('child_process');\nexec('rm -rf ' + dir);",
        "import { execSync as run } from 'node:child_process';\nrun(`du ${dir}`);",
        "import * as cp from 'child_process';\ncp.execSync(`cat ${f}`);",
        "require('child_process').exec(`ls ${dir}`);",
    ],
)
def test_exec_with_built_command(code):
    assert ids(code) == ["ZTG-JS-003"]


@pytest.mark.parametrize(
    "code",
    [
        "const cp = require('child_process');\ncp.exec('git status');",
        "const cp = require('child_process');\ncp.execFile('ls', [dir]);",
        "const m = /a(b)/.exec(`x${y}`);",
        "exec(`ls ${dir}`);",  # no child_process import: could be anything
        "db.exec(`ls ${dir}`);",
    ],
)
def test_exec_lookalikes(code):
    assert ids(code) == []


# --- ZTG-JS-004 -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "db.query(`SELECT * FROM users WHERE id = ${id}`)",
        "const q = `select name from users where id = ${id}`;",
        "db.run(`INSERT INTO logs (msg) VALUES ('${msg}')`)",
        "db.query(`UPDATE users SET name = '${name}' WHERE id = 1`)",
        "db.query(`DELETE FROM t WHERE id = ${id}`)",
        "prisma.$queryRawUnsafe(`SELECT * FROM t WHERE a = ${a}`)",
    ],
)
def test_sql_in_template(code):
    assert ids(code, "db.ts") == ["ZTG-JS-004"]


@pytest.mark.parametrize(
    "code",
    [
        "db.query('SELECT * FROM users WHERE id = $1', [id])",
        "db.query(sql`SELECT * FROM users WHERE id = ${id}`)",
        "prisma.$queryRaw`SELECT * FROM t WHERE a = ${a}`",
        "db.query(`SELECT * FROM users`)",
        "label = `Select an option from ${list}`",
        "msg = `Update available, set ${version}`",
    ],
)
def test_safe_sql(code):
    assert ids(code, "db.ts") == []


# --- ZTG-JS-005 -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "new https.Agent({ rejectUnauthorized: false })",
        "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';",
        "process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = 0;",
    ],
)
def test_tls_off(code):
    assert ids(code) == ["ZTG-JS-005"]


@pytest.mark.parametrize(
    "code", ["new https.Agent({ rejectUnauthorized: true })", "// rejectUnauthorized: false"]
)
def test_tls_on(code):
    assert ids(code) == []


# --- output ---------------------------------------------------------------------------------


def test_one_finding_per_rule_and_line():
    assert ids("el.innerHTML = a; el.innerHTML = b;") == ["ZTG-JS-002"]


# --- ZTG-JS-006 secret written to a log (#46) -----------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        'console.log("login", user, password);',
        "console.log(`token=${token}`);",
        "logger.info('key ' + process.env.API_KEY);",
        "this.logger.warn({ password });",
        "log.debug('body', req.body.password);",
        "console.error('auth', user?.accessToken);",
        "auditLogger.info({ user, secret: config.clientSecret });",
    ],
)
def test_secret_in_log_reported(code):
    assert ids(code + "\n") == ["ZTG-JS-006"]


@pytest.mark.parametrize(
    "code",
    [
        "console.log('length', token.length);",
        "console.log('masked', mask(token));",  # hidden by a call
        "console.log('start', token.slice(0, 4));",
        "console.log({ password: '***' });",  # the key names it, the value is safe
        "console.log('hash', passwordHash);",  # the last word decides
        "console.log('tokens', tokens);",
        "console.log('password changed for', user.name);",
        "// console.log(password);",
        "const msg = 'console.log(password)';",
        "dialog.info(password);",  # not a logger
    ],
)
def test_secret_in_log_not_reported(code):
    assert ids(code + "\n") == []


def test_secret_in_log_across_lines():
    code = "logger.info(\n  'login',\n  password,\n);\n"
    [finding] = JavaScriptRulesDetector().scan(SourceFile(Path("a.js"), code))
    assert (finding.rule_id, finding.line) == ("ZTG-JS-006", 1)


# --- ZTG-JS-007 error details sent to the client (#46) --------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "res.status(500).send(err.stack);",
        "res.status(500).json({ error: err.message, stack: err.stack });",
        "response.end(error.stack);",
        "reply.send({ trace: e.stack });",
        # Found while recording the demo (#106): a longer chain over several lines.
        "res.status(status)\n  .type('text/plain')\n  .send(\n    `Error: ${err.message}\\n` +\n"
        "    `${err.stack || ''}`\n  );",
        "res.set('X-Id', id).status(500).json({ stack: err.stack });",
    ],
)
def test_stack_to_client_reported(code):
    assert ids(code + "\n") == ["ZTG-JS-007"]


@pytest.mark.parametrize(
    "code",
    [
        "res.status(500).json({ error: 'internal error' });",
        "logger.error(err.stack); res.status(500).send('error');",  # logged on the server
        "res.send(stack);",  # a variable named stack, not an error's
        "res.json({ error: err.message });",
        "res.status(500)\n  .type('text/plain')\n  .send('Something went wrong');",
    ],
)
def test_stack_to_client_not_reported(code):
    assert ids(code + "\n") == []


# --- ZTG-JS-008 path traversal (#47) --------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "res.sendFile(req.query.file);",
        "res.download(path.join(__dirname, 'uploads', req.params.name));",
        "fs.readFile(`./data/${req.query.name}`, cb);",
        "const file = req.query.file;\nres.sendFile(file);",
        "const { name } = req.body;\nfs.unlinkSync(path.join(UPLOADS, name));",
        "await fs.promises.writeFile(dir + '/' + req.body.filename, data);",
    ],
)
def test_path_traversal_reported(code):
    assert ids(code + "\n") == ["ZTG-JS-008"]


@pytest.mark.parametrize(
    "code",
    [
        "res.sendFile(req.params.name, { root: PUBLIC_DIR });",  # Express keeps it in the folder
        "res.sendFile(path.join(UPLOADS, path.basename(req.query.file)));",
        "const file = path.basename(req.query.file);\nres.sendFile(path.join(UPLOADS, file));",
        "res.sendFile(FILES[req.params.id]);",  # picks from a fixed set
        "const { id } = req.params;\nres.sendFile(FILES[id]);",
        "fs.readFile(path.join(__dirname, 'index.html'), cb);",
        "res.sendFile(file);",
        "// res.sendFile(req.query.file);",
    ],
)
def test_path_traversal_not_reported(code):
    assert ids(code + "\n") == []


ALLOWED_ID = "const ID = /^[A-Za-z0-9_-]+$/;\n"
SEND_ID = "res.sendFile(path.join(REPORTS, `${id}.txt`));"


@pytest.mark.parametrize(
    "code",
    [
        # Found while recording the demo (#106): the id was already checked.
        ALLOWED_ID
        + "const id = req.params.id;\nif (!ID.test(id)) return res.sendStatus(400);\n"
        + SEND_ID,
        "const id = req.params.id;\nif (!/^[a-z0-9]+$/i.test(id)) {\n  return res.end();\n}\n"
        + SEND_ID,
        "if (!/^\\d+$/.test(req.params.id)) return res.end();\n"
        "res.sendFile(path.join(DIR, req.params.id + '.txt'));",
        "const ID = /^[\\w-]{1,40}$/;\nconst { id } = req.params;\nif (!ID.test(id)) return;\n"
        + SEND_ID,
    ],
)
def test_path_checked_with_an_allow_list_not_reported(code):
    assert ids(code + "\n") == []


@pytest.mark.parametrize(
    "regex",
    [
        "/^[\\w.-]+$/",  # allows `..`
        "/^.+$/",  # anything
        "/[a-z0-9]+/",  # not anchored: `../x` contains letters
        "/^[a-z0-9]+/",  # anchored at the start only
        "/^[^/]+$/",  # a negated class still allows `..`
        "/^[a-z\\/]+$/",  # allows `/`
        "/^[a-z\\\\]+$/",  # allows `\`
        "/^\\S+$/",  # any non-space character
    ],
)
def test_path_checked_with_a_weak_regex_still_reported(regex):
    code = f"const id = req.params.id;\nif (!{regex}.test(id)) return;\n" + SEND_ID
    assert ids(code + "\n") == ["ZTG-JS-008"]


def test_checking_another_value_does_not_count():
    code = (
        ALLOWED_ID + "const id = req.params.id;\nconst kind = req.query.kind;\n"
        "if (!ID.test(kind)) return;\n" + SEND_ID
    )
    assert ids(code + "\n") == ["ZTG-JS-008"]


# --- ZTG-JS-009 server-side request forgery (#47) -------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "const r = await fetch(req.query.url);",
        "axios.get(req.body.webhook).then(done);",
        "const { target } = req.query;\nhttps.get(target, onResponse);",
        "got(`${req.query.base}/api/users`);",
        "axios({ url: req.body.url, method: 'get' });",
    ],
)
def test_ssrf_reported(code):
    assert ids(code + "\n") == ["ZTG-JS-009"]


@pytest.mark.parametrize(
    "code",
    [
        # the scheme and host are fixed: only the path or the query changes
        "fetch(`https://api.example.com/users/${req.params.id}`);",
        "const url = `https://api.example.com/users/${req.params.id}`;\nfetch(url);",
        "fetch('https://api.example.com/u/' + req.params.id);",
        "axios.get('https://api.example.com/search', { params: { q: req.query.q } });",
        "fetch(ALLOWED[req.query.site]);",  # picks from a fixed set
        "fetch(url);",
    ],
)
def test_ssrf_not_reported(code):
    assert ids(code + "\n") == []


@pytest.mark.parametrize(
    "code",
    [
        # Found by the detection corpus (#187): the host was already checked.
        "const url = new URL(String(req.query.url));\n"
        "if (!ALLOWED.has(url.hostname)) return res.sendStatus(400);\nconst r = await fetch(url);",
        "const target = req.query.url;\nconst u = new URL(target);\n"
        "if (!ALLOWED_HOSTS.includes(u.hostname)) {\n  throw new Error('host');\n}\n"
        "await fetch(target);",
        "const url = req.query.url;\n"
        "if (new URL(url).hostname !== 'api.example.com') return res.sendStatus(400);\n"
        "await fetch(url);",
    ],
)
def test_ssrf_after_an_allow_list_check_not_reported(code):
    assert ids(code + "\n") == []


@pytest.mark.parametrize(
    "code",
    [
        "const url = new URL(String(req.query.url));\n"
        "if (!ALLOWED.has(url.hostname)) console.warn('odd host');\nawait fetch(url);",
        "const url = req.query.url;\n"
        "if (ALLOWED.has(new URL(url).hostname)) return res.sendStatus(400);\nawait fetch(url);",
        "const url = req.query.url;\nawait fetch(url);\n"
        "if (new URL(url).hostname !== 'a.example') return;",
        "const url = req.query.url;\nconst other = req.query.other;\n"
        "if (!ALLOWED.has(new URL(other).hostname)) return;\nawait fetch(url);",
    ],
    ids=["only logs", "inverted", "after the request", "another value"],
)
def test_ssrf_with_a_check_that_does_not_protect_still_reported(code):
    assert ids(code + "\n") == ["ZTG-JS-009"]


def test_hook_end_to_end(tmp_path):
    path = tmp_path / "api.ts"
    path.write_text("db.query(`SELECT * FROM t WHERE id = ${req.params.id}`);\n", encoding="utf-8")
    payload = {"tool_name": "Write", "tool_input": {"file_path": str(path)}}
    stderr = io.BytesIO()
    code = main(
        stdin=io.BytesIO(json.dumps(payload).encode()),
        stderr=stderr,
        env={"CLAUDE_PROJECT_DIR": str(tmp_path)},
    )
    assert code == 2
    assert (
        stderr.getvalue()
        .decode()
        .splitlines()[1]
        .startswith(
            "api.ts:1  ZTG-JS-004 SQL injection (template string) (CWE-89)  use placeholders"
        )
    )
