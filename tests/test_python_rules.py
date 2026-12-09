"""Python vulnerability rules (issue #18). Examples per rule live in tests/rules/ (#21)."""

import io
import json
from pathlib import Path

import pytest

from zero_token_guard.detectors import PythonRulesDetector, SourceFile, default_detectors
from zero_token_guard.hook import main
from zero_token_guard.rules import all_rules


def ids(code, name="app.py"):
    return [f.rule_id for f in PythonRulesDetector().scan(SourceFile(Path(name), code))]


def test_enabled_by_default_and_only_for_python():
    assert any(isinstance(d, PythonRulesDetector) for d in default_detectors())
    assert PythonRulesDetector().handles(Path("app.py"))
    assert not PythonRulesDetector().handles(Path("app.js"))


def test_every_rule_has_full_metadata():
    rules = [rule for rule in all_rules() if rule.detector == "python"]
    assert [rule.rule_id for rule in rules] == [f"ZTG-PY-{n:03d}" for n in range(1, 12)]
    assert all(rule.problems() == [] for rule in rules)


@pytest.mark.parametrize("code", ["def broken(:\n    pass\n", "x = '\\N{nope}'\n", ""])
def test_files_that_do_not_parse_are_skipped(code):
    assert ids(code) == []


# --- ZTG-PY-001 SQL injection ---------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        'cur.execute(f"SELECT * FROM t WHERE id = {i}")',
        'cur.execute("SELECT * FROM t WHERE id = " + str(i))',
        'cur.execute("SELECT * FROM t WHERE id = %s" % i)',
        'cur.execute("SELECT * FROM t WHERE id = {}".format(i))',
        'cur.executemany("INSERT INTO t VALUES (" + v + ")", rows)',
        "User.objects.raw(f\"SELECT * FROM users WHERE name = '{name}'\")",
        'pd.read_sql(f"SELECT * FROM {table}", conn)',
        'session.execute(text(f"DELETE FROM t WHERE id = {i}"))',
        'q = f"SELECT {col} FROM t"\ncur.execute(q)',
        'q = "SELECT * FROM t WHERE "\nq += "name = \'" + name + "\'"\ncur.execute(q)',
        'def f(cur, x):\n    q = "SELECT " + x\n    cur.execute(q)\n',
    ],
)
def test_sql_built_from_input(code):
    assert ids(code) == ["ZTG-PY-001"]


@pytest.mark.parametrize(
    "code",
    [
        'cur.execute("SELECT * FROM t WHERE id = %s", (i,))',
        'cur.execute("SELECT * FROM t WHERE id = ?", [i])',
        'cur.execute("SELECT * FROM t WHERE id = :id", {"id": i})',
        'cur.execute("SELECT * " + "FROM t")',
        "cur.execute(f\"SELECT * FROM t {'LIMIT 1'}\")",
        'c = "AND a = 1" if x else ""\ncur.execute(f"SELECT * FROM t WHERE b = ? {c}", [b])',
        "cur.execute(QUERY, params)",
        'execute(f"run {job}")',  # a function called execute, not a cursor method
        'log.info(f"SELECT * FROM t WHERE id = {i}")',
    ],
)
def test_parameterized_or_constant_sql(code):
    assert ids(code) == []


def test_variable_from_another_function_is_not_mixed_up():
    code = (
        "def a(x):\n    q = 'SELECT ' + x\n    return q\n\n"
        "def b(cur):\n    q = 'SELECT 1'\n    cur.execute(q)\n"
    )
    assert ids(code) == []


# --- ZTG-PY-002 eval / exec -----------------------------------------------------------------


@pytest.mark.parametrize("code", ["eval(user_input)", "exec(code, {})", "eval(f'{a} + {b}')"])
def test_eval_on_input(code):
    assert ids(code) == ["ZTG-PY-002"]


@pytest.mark.parametrize(
    "code", ["eval('1 + 1')", "ast.literal_eval(text)", "model.eval()", "self.exec(cmd)"]
)
def test_safe_eval_lookalikes(code):
    assert ids(code) == []


# --- ZTG-PY-003 command injection -----------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        'subprocess.run(f"ls {path}", shell=True)',
        'subprocess.Popen("ping " + host, shell=True)',
        "subprocess.check_output(cmd, shell=True)",
        "subprocess.call(args=cmd, shell=True)",
        "run(cmd, shell=use_shell)",
        'os.system("rm -rf " + folder)',
        "os.popen(command)",
    ],
)
def test_shell_with_input(code):
    assert ids(code) == ["ZTG-PY-003"]


@pytest.mark.parametrize(
    "code",
    [
        'subprocess.run(["ls", path])',
        'subprocess.run(f"ls {path}", shell=False)',
        'subprocess.run("ls -la", shell=True)',
        'subprocess.run(["ls", "-la"], shell=True)',
        'os.system("clear")',
        "asyncio.run(main(), debug=True)",
    ],
)
def test_safe_commands(code):
    assert ids(code) == []


# --- ZTG-PY-004 TLS -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "requests.get(url, verify=False)",
        "requests.post(url, json=data, verify=False)",
        "session.request('GET', url, verify=False)",
        "httpx.Client(verify=False)",
        "ctx = ssl._create_unverified_context()",
    ],
)
def test_tls_checks_disabled(code):
    assert ids(code) == ["ZTG-PY-004"]


@pytest.mark.parametrize(
    "code",
    ["requests.get(url)", "requests.get(url, verify='ca.pem')", "jwt.decode(t, verify=False)"],
)
def test_tls_checks_kept(code):
    assert ids(code) == []


# --- ZTG-PY-005 deserialization -------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "pickle.loads(data)",
        "pickle.load(f)",
        "dill.loads(blob)",
        "yaml.load(text)",
        "yaml.load(text, Loader=yaml.Loader)",
        "yaml.load(text, yaml.UnsafeLoader)",
        "yaml.unsafe_load(text)",
    ],
)
def test_unsafe_deserialization(code):
    assert ids(code) == ["ZTG-PY-005"]


@pytest.mark.parametrize(
    "code",
    [
        "json.loads(data)",
        "yaml.safe_load(text)",
        "yaml.load(text, Loader=yaml.SafeLoader)",
        "yaml.load(text, Loader=MyLoader)",
        "pickle.dumps(obj)",
    ],
)
def test_safe_deserialization(code):
    assert ids(code) == []


# --- ZTG-PY-006 DEBUG -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "reported"),
    [
        ("settings.py", True),
        ("myproject/settings/production.py", True),
        ("config/base.py", True),
        ("settings_prod.py", True),
        ("settings_dev.py", False),
        ("settings/local.py", False),
        ("tests/settings.py", False),
        ("app.py", False),
    ],
)
def test_debug_only_in_production_settings(name, reported):
    assert ids("DEBUG = True\n", name) == (["ZTG-PY-006"] if reported else [])


FLASK = "from flask import Flask\napp = Flask(__name__)\n"


@pytest.mark.parametrize(
    "run",
    [
        "app.run(debug=True)",
        "app.run(host='0.0.0.0', port=80, debug=True)",
        "app.run(debug=1)",
        "if __name__ == '__main__':\n    app.run(debug=True)",
        "def main():\n    application.run(debug=True)",
        "socketio.run(app, debug=True)",
    ],
)
def test_flask_debugger_turned_on(run):
    assert ids(FLASK + run + "\n") == ["ZTG-PY-006"]
    assert ids("import flask\napp = flask.Flask(__name__)\n" + run + "\n") == ["ZTG-PY-006"]


@pytest.mark.parametrize(
    ("code", "name"),
    [
        (FLASK + "app.run()\n", "app.py"),
        (FLASK + "app.run(debug=False)\n", "app.py"),
        (FLASK + "app.run(debug=0)\n", "app.py"),
        (FLASK + "app.run(debug=os.environ.get('FLASK_DEBUG') == '1')\n", "app.py"),
        (FLASK + "app.run(debug=settings.DEBUG)\n", "app.py"),
        ("server.run(debug=True)\n", "app.py"),  # not a Flask module
        (FLASK + "import subprocess\nsubprocess.run(['ls'], debug=True)\n", "app.py"),
        (FLASK + "import asyncio\nasyncio.run(main(), debug=True)\n", "app.py"),
        (FLASK + "import uvicorn\nuvicorn.run(asgi, debug=True)\n", "app.py"),
        (FLASK + "app.run(debug=True)\n", "tests/test_app.py"),
        (FLASK + "app.run(debug=True)\n", "examples/hello.py"),
        (FLASK + "app.run(debug=True)\n", "run_dev.py"),
        (FLASK + "class DevServer:\n    def start(self):\n        app.run(debug=True)\n", "srv.py"),
    ],
)
def test_flask_debugger_left_alone(code, name):
    assert ids(code, name) == []


def test_debug_from_the_environment_is_fine():
    assert ids('DEBUG = os.environ.get("DEBUG") == "1"\n', "settings.py") == []
    assert ids("def f():\n    DEBUG = True\n", "settings.py") == []


# --- ZTG-PY-007 secret written to a log (#46) -----------------------------------------------


def in_function(line):
    return f"import logging, traceback\n\ndef view(user):\n    {line}\n"


@pytest.mark.parametrize(
    "line",
    [
        "logger.info('login %s %s', user, password)",
        "logging.debug(f'token={token}')",
        "self.logger.warning('key: ' + settings.SECRET_KEY)",
        "log.info('form %s', request.form['password'])",
        "logger.info('creds %s', str(credentials))",
        "app.logger.error('api key %s', api_key)",
        "_log.debug('auth', extra={'value': user.access_token})",
        "audit_logger.info('new %s', privateKey)",
    ],
)
def test_secret_in_log_reported(line):
    assert ids(in_function(line)) == ["ZTG-PY-007"]


@pytest.mark.parametrize(
    "line",
    [
        "logger.info('token length %d', len(token))",  # the value is hidden by a call
        "logger.info('masked %s', mask(token))",
        "logger.info('has password: %s', password is not None)",  # only a yes or no
        "logger.info('hash %s', password_hash)",  # the last word decides
        "logger.info('tokens %d', token_count)",
        "logger.info('tokenizer %s', tokenizer)",
        "logger.info('password changed for %s', user.name)",  # only the message mentions it
        "print(password)",  # printing is a program's output, not a log
        "results.info(password)",  # not a logger
        "login.info(password)",
    ],
)
def test_secret_in_log_not_reported(line):
    assert ids(in_function(line)) == []


def test_secret_name_words():
    from zero_token_guard.detectors.python_rules import is_secret_name

    for name in ["password", "DB_PASSWORD", "accessToken", "API_KEY", "apiKey", "secret"]:
        assert is_secret_name(name), name
    for name in ["passwordHash", "token_count", "tokens", "keyboard", "secretary", "monkey"]:
        assert not is_secret_name(name), name


# --- ZTG-PY-008 error details sent to the client (#46) --------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "return jsonify(error=traceback.format_exc()), 500",
        "return {'error': traceback.format_exc()}, 500",
        "return Response(traceback.format_exc(), status=500)",
        "raise HTTPException(status_code=500, detail=traceback.format_exc())",
        "return JSONResponse({'trace': traceback.format_exception(exc)}, status_code=500)",
        # only the debug branch is excused
        "return Response('' if is_debug else traceback.format_exc(), 500)",
    ],
)
def test_traceback_to_client_reported(line):
    assert ids(in_function(line)) == ["ZTG-PY-008"]


@pytest.mark.parametrize(
    "line",
    [
        "logger.error(traceback.format_exc())",  # logged on the server: the right way
        "return traceback.format_exc()",  # a helper, not a response
        "return {'error': 'internal error', 'id': error_id}, 500",
        "return {'error': traceback.format_exc()}, 200",  # not an error status
        "return HttpResponseServerError(traceback.format_exc() if settings.DEBUG else 'Error')",
    ],
)
def test_traceback_to_client_not_reported(line):
    assert ids(in_function(line)) == []


# --- ZTG-PY-009 path traversal (#47) --------------------------------------------------------


def view(body, decorator=""):
    lines = "\n".join(f"    {line}" for line in body.split("\n"))
    return f"import os\nfrom flask import request\n\n{decorator}\ndef view(name):\n{lines}\n"


@pytest.mark.parametrize(
    ("body", "decorator"),
    [
        ('return open(request.args["f"]).read()', ""),
        ('path = request.args.get("f")\nreturn send_file(path)', ""),
        ('return send_file(os.path.join(UPLOADS, request.args["f"]))', ""),
        ("path = f\"{UPLOADS}/{request.form['file']}\"\nos.remove(path)", ""),
        ('return (UPLOADS / request.args["f"]).read_text()', ""),
        ('doc = request.files["doc"]\ndoc.save(os.path.join(UPLOADS, doc.filename))', ""),
        ("return send_file(name)", '@app.route("/files/<path:name>")'),
        ('return FileResponse(f"files/{name}")', '@app.get("/files/{name}")'),
        ('return FileResponse(open(request.GET["f"], "rb"))', ""),
    ],
)
def test_path_traversal_reported(body, decorator):
    assert ids(view(body, decorator)) == ["ZTG-PY-009"]


@pytest.mark.parametrize(
    ("body", "decorator"),
    [
        ('path = secure_filename(request.args["f"])\nreturn send_file(f"{UPLOADS}/{path}")', ""),
        ('return send_from_directory(UPLOADS, request.args["f"])', ""),  # checks the path itself
        ('doc = request.files["doc"]\ndoc.save(UPLOADS / secure_filename(doc.filename))', ""),
        ('return open(os.path.basename(request.args["f"]))', ""),
        ('return open(REPORTS[request.args["k"]])', ""),  # picks from a fixed set
        ("return send_file(name)", ""),  # not a route parameter
        ("return send_file(FILES[name])", '@app.route("/files/<int:name>")'),
        ('return open("data.txt").read() + request.args["x"]', ""),
        ('user.save(request.form["name"])', ""),  # a model, not an uploaded file
    ],
)  # fmt: skip
def test_path_traversal_not_reported(body, decorator):
    assert ids(view(body, decorator)) == []


# --- ZTG-PY-010 server-side request forgery (#47) -------------------------------------------


@pytest.mark.parametrize(
    ("body", "decorator"),
    [
        ('return requests.get(request.args["url"]).text', ""),
        ('url = request.json["webhook"]\nhttpx.post(url, json=data)', ""),
        ('urllib.request.urlopen(request.form["feed"])', ""),
        ('requests.request("GET", request.args.get("u"))', ""),
        ('requests.get(url=request.args["u"], timeout=5)', ""),
        ("requests.get(f\"{request.args['base']}/api/users\")", ""),
        ("return requests.get(name)", '@app.get("/proxy/{name}")'),
    ],
)
def test_ssrf_reported(body, decorator):
    assert ids(view(body, decorator)) == ["ZTG-PY-010"]


@pytest.mark.parametrize(
    "body",
    [
        # the scheme and host are fixed: only the path or the query changes
        "requests.get(f\"https://api.example.com/users/{request.args['id']}\")",
        'url = "https://api.example.com/u/" + request.args["id"]\nrequests.get(url)',
        'requests.get("https://api.example.com/{}".format(request.args["id"]))',
        'requests.get(API_URL, params={"q": request.args["q"]})',
        'requests.get(ALLOWED[request.args["site"]])',  # picks from a fixed set
        "requests.get(name)",  # not a route parameter
        'cache.get(request.args["url"])',  # not an HTTP client
    ],
)
def test_ssrf_not_reported(body):
    assert ids(view(body)) == []


HOST = "urlparse(url).hostname"
URL_SOURCE = 'url = request.args["url"]\n'


@pytest.mark.parametrize(
    "body",
    [
        # Found by the detection corpus (#187): the host was already checked.
        f"if {HOST} not in ALLOWED_HOSTS:\n    abort(400)\nreturn requests.get(url).text",
        "host = urlparse(url).netloc\nif host not in ALLOWED:\n    raise ValueError(host)\n"
        "return requests.get(url).text",
        "parsed = urlparse(url)\nif not parsed.hostname in ALLOWED:\n    return 'no', 400\n"
        "return requests.get(url).text",
        f"if {HOST} in ALLOWED:\n    return requests.get(url).text\nreturn 'no', 400",
        f"if {HOST} != 'api.example.com':\n    abort(400)\nreturn requests.get(url).text",
        f"if not url or {HOST} not in ALLOWED:\n    abort(400)\nreturn requests.get(url).text",
        "if url not in ALLOWED_URLS:\n    abort(400)\nreturn requests.get(url).text",
    ],
)
def test_ssrf_after_an_allow_list_check_not_reported(body):
    assert ids(view(URL_SOURCE + body)) == []


@pytest.mark.parametrize(
    "body",
    [
        f"if {HOST} not in ALLOWED_HOSTS:\n    print('odd host')\nreturn requests.get(url).text",
        f"if {HOST} in ALLOWED_HOSTS:\n    abort(400)\nreturn requests.get(url).text",
        f"r = requests.get(url).text\nif {HOST} not in ALLOWED_HOSTS:\n    abort(400)\nreturn r",
        f"if {HOST} not in ALLOWED_HOSTS:\n    abort(400)\nurl = request.args['other']\n"
        "return requests.get(url).text",
        "other = request.args['o']\nif urlparse(other).hostname not in ALLOWED:\n    abort(400)\n"
        "return requests.get(url).text",
        "if url not in request.args:\n    abort(400)\nreturn requests.get(url).text",
        f"if url and {HOST} not in ALLOWED:\n    abort(400)\nreturn requests.get(url).text",
    ],
    ids=[
        "only logs",
        "inverted",
        "after the request",
        "reassigned",
        "another value",
        "request keys",
        "skipped when empty",
    ],
)
def test_ssrf_with_a_check_that_does_not_protect_still_reported(body):
    assert ids(view(URL_SOURCE + body)) == ["ZTG-PY-010"]


def test_a_check_in_another_function_does_not_count():
    code = view(URL_SOURCE + f"if {HOST} not in ALLOWED:\n    abort(400)") + (
        "\ndef other():\n    url = request.args['url']\n    return requests.get(url).text\n"
    )
    assert ids(code) == ["ZTG-PY-010"]


def test_path_after_an_allow_list_check_not_reported():
    body = 'f = request.args["f"]\nif f not in ALLOWED_FILES:\n    abort(404)\nreturn send_file(f)'
    assert ids(view(body)) == []


# --- ZTG-PY-011 CSRF protection turned off (#47) --------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "@csrf_exempt\ndef hook(request):\n    return HttpResponse('ok')\n",
        "@decorators.csrf_exempt\ndef hook(request):\n    pass\n",
        "@method_decorator(csrf_exempt, name='dispatch')\nclass Hook(View):\n    pass\n",
        "WTF_CSRF_ENABLED = False\n",
        "app.config['WTF_CSRF_ENABLED'] = False\n",
        "app.config.update(WTF_CSRF_ENABLED=False, DEBUG=False)\n",
        "class ProductionConfig:\n    WTF_CSRF_ENABLED = False\n",
    ],
)
def test_csrf_off_reported(code):
    assert ids(code) == ["ZTG-PY-011"]


@pytest.mark.parametrize(
    ("code", "name"),
    [
        ("class TestingConfig(Config):\n    WTF_CSRF_ENABLED = False\n", "config.py"),
        ("class DevConfig:\n    WTF_CSRF_ENABLED = False\n", "config.py"),
        ("WTF_CSRF_ENABLED = False\n", "tests/conftest.py"),  # test settings
        ("WTF_CSRF_ENABLED = False\n", "settings/local.py"),
        ("WTF_CSRF_ENABLED = True\n", "config.py"),
        ("def hook(request):\n    return HttpResponse('csrf_exempt')\n", "views.py"),
    ],
)
def test_csrf_off_not_reported(code, name):
    assert ids(code, name) == []


# --- output ---------------------------------------------------------------------------------


def test_findings_point_at_the_call_line():
    code = "import os\n\n\ndef f(x):\n    return eval(x)\n"
    [finding] = PythonRulesDetector().scan(SourceFile(Path("a.py"), code))
    assert (finding.line, finding.cwe) == (5, "CWE-95")


def test_hook_end_to_end(tmp_path):
    path = tmp_path / "db.py"
    path.write_text(
        "def find(cur, name):\n    cur.execute(f\"SELECT * FROM u WHERE n = '{name}'\")\n",
        encoding="utf-8",
    )
    payload = {"tool_name": "Edit", "tool_input": {"file_path": str(path)}}
    stderr = io.BytesIO()
    code = main(
        stdin=io.BytesIO(json.dumps(payload).encode()),
        stderr=stderr,
        env={"CLAUDE_PROJECT_DIR": str(tmp_path)},
    )
    assert code == 2
    assert stderr.getvalue().decode().splitlines()[1] == (
        "db.py:2  ZTG-PY-001 SQL injection (CWE-89)  "
        "use a parameterized query: execute(sql, params) with placeholders, never string building"
    )
