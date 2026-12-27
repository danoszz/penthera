/** Who chooses the host or the file, in Python (lib/whitebox/py-addresses.js). */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { findPySinks } from "../lib/whitebox/py-sinks.js";
import { scanCodeSinks } from "../lib/whitebox/code-sinks.js";

const read = (src) => {
  const cut = [];
  const hits = findPySinks(src, { onIncomplete: (x) => cut.push(x) }).filter((h) => h.checked);
  return { cut, seen: [...new Set(hits.map((h) => `${h.pattern} ${h.checked}`))].join(", ") };
};
const IMPORTS = "import os\nimport requests, httpx\nfrom pathlib import Path\nfrom urllib.parse import urlparse, urljoin\nfrom flask import Flask, request, redirect, send_file, url_for\nfrom fastapi import FastAPI, UploadFile, Depends\nfrom fastapi.responses import FileResponse, RedirectResponse\napp = FastAPI()\n";
const lines = (body) => body.split("\n").map((l) => `    ${l}`).join("\n");
const FLASK = (body, path = "/x") => `${IMPORTS}\n@app.route("${path}")\ndef view():\n${lines(body)}\n`;
const FAST = (params, body, path = "/x") => `${IMPORTS}\n@app.post("${path}")\nasync def view(${params}):\n${lines(body)}\n`;

describe("a visitor chooses the host or the file", () => {
  it.each([
    ["a Flask query", "ssrf none", FLASK("url = request.args.get('url', '')\nreturn requests.get(url, timeout=5).text")],
    ["a JSON body", "ssrf none", FLASK("data = request.get_json(silent=True) or request.form\nreturn requests.post(data['hook']).text")],
    ["a FastAPI model", "ssrf none", FAST("body: Hook", "async with httpx.AsyncClient() as client:\n    r = await client.get(str(body.url))")],
    ["a FastAPI query", "ssrf none", FAST("url: str, db: Session = Depends(get_db)", "return httpx.get(url)")],
    ["await request.json()", "ssrf none", FAST("request: Request", "data = await request.json()\nreturn httpx.get(data['url'])")],
    ["request() with the address second", "ssrf none", FLASK("return requests.request('GET', request.args['u']).text")],
    ["urllib with a Request object", "ssrf none", `import urllib.request\n${FLASK("r = urllib.request.Request(request.args['u'])\nreturn urllib.request.urlopen(r).read()")}`],
    ["a session", "ssrf none", FLASK("s = requests.Session()\nreturn s.get(request.args.get('u')).text")],
    ["only the host", "ssrf none", FLASK("host = request.args['host']\nreturn requests.get(f'https://{host}/status').text")],
    ["a host in a % text", "ssrf none", FLASK("return requests.get('https://%s/x' % request.args['h']).text")],
    ["a host in format()", "ssrf none", FLASK("return requests.get('https://{}/x'.format(request.args['h'])).text")],
    ["a source inside an f-string", "ssrf none", FLASK("return requests.get(f\"http://{request.args.get('h')}/x\").text")],
    ["urljoin, where a full address wins", "ssrf none", FLASK("return requests.get(urljoin('https://api.x.com/', request.args['p'])).text")],
    ["a helper in the same file", "ssrf none", `${IMPORTS}\ndef load(u, t=5):\n    return requests.get(u, timeout=t)\n\n@app.route("/x")\ndef view():\n    return load(request.args['u']).text\n`],
    ["a wrapper that checks nothing", "open-redirect none", `${IMPORTS}\ndef target(u):\n    return u or "/"\n\n@app.route("/x")\ndef view():\n    return redirect(target(request.args.get("next")))\n`],
    ["a redirect with a fallback", "open-redirect none", FLASK("return redirect(request.args.get('next') or url_for('index'))")],
    ["a FastAPI redirect", "open-redirect none", FAST("next: str = '/'", "return RedirectResponse(next, status_code=303)")],
    ["a Django redirect", "open-redirect none", "from django.shortcuts import redirect\ndef done(request):\n    return redirect(request.GET.get('next', '/'))\n"],
    ["a joined path", "path-traversal none", FLASK("path = os.path.join(app.config['DIR'], request.args.get('name', 'a.pdf'))\nif not os.path.isfile(path):\n    abort(404)\nreturn send_file(path)")],
    ["a path with :path in the route", "path-traversal none", FAST("file_path: str", "return FileResponse(os.path.join(DIR, file_path))", "/f/{file_path:path}")],
    ["a Path with a slash", "path-traversal none", FAST("name: str", "return (BASE / name).read_text()\n").replace("(BASE / name).read_text()", "open(BASE / name).read()")],
    ["a Path read by its method", "path-traversal none", FAST("name: str", "p = Path('/data') / name\nreturn p.read_text()")],
    ["get_data()", "ssrf none", FLASK("return requests.get(request.get_data(as_text=True)).text")],
    ["a loop over a list", "ssrf none", FLASK("for u in request.json['urls']:\n    requests.get(u)")],
    ["json.loads", "ssrf none", FLASK("d = json.loads(request.data)\nreturn requests.get(d['url']).text")],
    [":= in a condition", "ssrf none", FLASK("if (u := request.args.get('u')):\n    return requests.get(u).text")],
    ["the request under another name", "ssrf none", FAST("req: Request", "data = await req.json()\nreturn httpx.get(data['url'])")],
    ["a session made on the spot", "ssrf none", FLASK("return requests.Session().get(request.args['u']).text")],
    ["a Path opened by its method", "path-traversal none", FAST("name: str", "p = BASE / name\nwith p.open() as f:\n    return f.read()")],
    ["the extension in front, by number", "path-traversal none", FLASK("f = request.files['file']\next = f.filename.rsplit('.', 1)[1]\nf.save('{1}{0}'.format(uuid.uuid4().hex, ext))")],
    ["the name part of a list of parts", "path-traversal none", FLASK("f = request.files['file']\nparts = f.filename.rsplit('.', 1)\nf.save(os.path.join('up', f'{parts[0]}.{parts[1]}'))")],
    ["a host behind a scheme that is filled in", "ssrf none", FLASK("return requests.get('{}://{}/x'.format('https', request.args['h'])).text")],
    ["a width that is filled in", "path-traversal none", FLASK("return open('{:>{w}}'.format(request.args['n'], w=3)).read()")],
    ["a taken name, which is no check on it", "path-traversal none", FLASK("f = request.files['file']\nif f.filename in os.listdir('up'):\n    return 'exists', 409\nf.save(os.path.join('up', f.filename))")],
    ["a taken name from a list", "path-traversal none", FLASK("n = request.form['n']\nfiles = os.listdir('up')\nif n in files:\n    n = '1' + n\nopen(os.path.join('up', n), 'wb').write(b)")],
    ["parts that are set again in a branch", "path-traversal none", FLASK("f = request.files['file']\nparts = f.filename.rsplit('.', 1)\nif x:\n    parts = request.form.getlist('p')\nf.save(os.path.join('up', f'a.{parts[1]}'))")],
    ["a host by name, given last", "ssrf none", FLASK("return requests.get('https://{host}/{id}'.format(id=1, host=request.args['h'])).text")],
    ["the name part of an upload", "path-traversal none", FLASK("f = request.files['file']\nname, ext = os.path.splitext(f.filename)\nf.save(os.path.join('up', name + '_1' + ext))")],
    ["a table that falls back on the value", "ssrf none", FLASK("url = request.args['u']\nurl = ALIASES.get(url, url)\nreturn requests.get(url).text")],
    ["one part reworked, the other raw", "path-traversal none", FLASK("f = request.files['file']\nfolder = request.form['d']\nfolder = tidy(folder)\nf.save(os.path.join('up', folder, f.filename))")],
    ["whether it is there, which is no check", "path-traversal none", FLASK("n = request.args['n']\npath = os.path.join(BASE, n)\nif not os.path.exists(path):\n    abort(404)\nreturn send_file(path)")],
    ["one part checked, the other not", "path-traversal none", FLASK("a = request.form['a']\nb = request.form['b']\nif not is_allowed(a):\n    abort(400)\nreturn send_file(os.path.join(a, b))")],
    ["names that pass a value around in a loop", "path-traversal none", FLASK("a = 'x'\nb = 'y'\nfor _ in range(3):\n    open(a)\n    open(b)\n    b = a\n    a = b\n    a = request.args['n']")],
    ["a function with a long text in it", "ssrf none", `${IMPORTS}\n@app.get("/x")\ndef view(url: str):\n    cur.execute("""\nSELECT 1\n""")\n    return requests.get(url).text\n`],
    ["a loop with a long text in it", "path-traversal none", FLASK("n = 'x'\nfor _ in range(3):\n    open(n)\n    q = \"\"\"\nSELECT\n\"\"\"\n    n = request.args['n']").replace("\n    SELECT\n    \"\"\"", "\nSELECT\n\"\"\"")],
    [":= and a use on one line", "ssrf none", FLASK("if (url := request.args.get('url')) and requests.get(url).ok:\n    return 'ok'")],
    ["a value written back later in a loop", "ssrf none", FLASK("url = 'https://a.com/'\nwhile url:\n    r = requests.get(url)\n    url = request.args['next']")],
    ["a folder in what looks like an extension", "path-traversal none", FLASK("n = request.args['n']\next = n.split('.', 1)[1]\nreturn open('/d/' + ext).read()")],
    ["an extension on its own, which can be /etc/passwd", "path-traversal none", FLASK("n = request.args['n']\nreturn open(n.rsplit('.', 1)[-1]).read()")],
    ["a body model named like settings", "ssrf none", `class Settings(BaseModel):\n    url: str\n${FAST("settings: Settings", "return requests.post(settings.url).text")}`],
    ["a model that holds the query", "ssrf none", FAST("q: Annotated[ListParams, Depends()]", "return requests.get(q.url).text")],
    ["an image saved under a sent name", "path-traversal none", FLASK("img = Image.open(BytesIO(b))\nimg.save(UP + request.form['n'])")],
    ["a value cleaned in one branch only", "path-traversal none", FLASK("name = request.args['n']\nif len(name) > 9:\n    name = secure_filename(name)\nreturn send_file(os.path.join('files', name))")],
    ["a clean value replaced in a loop", "ssrf none", FLASK("url = 'https://a.com/x'\nfor i in range(3):\n    requests.get(url)\n    url = request.args['u']")],
    ["a value through a hundred names", "ssrf none", FLASK(`a0 = request.args['u']\n${Array.from({ length: 100 }, (_, i) => `a${i + 1} = a${i}`).join("\n")}\nreturn requests.get(a100).text`)],
    ["an upload under its own name", "path-traversal none", FAST("file: UploadFile", "with open(f'uploads/{file.filename}', 'wb') as f:\n    f.write(await file.read())")],
    ["a Flask upload under its own name", "path-traversal none", FLASK("f = request.files['file']\nf.save(os.path.join('uploads', f.filename))")],
  ])("%s", (_, want, src) => expect(read(src)).toEqual({ cut: [], seen: want }));
});

describe("the file chooses", () => {
  it.each([
    ["a fixed host", FAST("item: str", "return httpx.get(f'https://api.x.com/v1/{item}')")],
    ["a base address in a constant", `BASE = "https://api.x.com/v1/"\n${FAST("item: str", "httpx.get(BASE + item)\nreturn httpx.get(f'{BASE}{item}')")}`],
    ["a base address from the settings", FAST("item: str", "return httpx.get(f'{settings.API}/v1/{item}')")],
    ["request data in the query and the body only", FLASK("return requests.post('https://api.x.com', params=request.args, json=request.get_json()).text")],
    ["a query added to an address", FLASK("url = 'https://api.x.com/s?a=1'\nurl += '&q=' + request.args['q']\nreturn requests.get(url).text")],
    ["a number", FAST("item: int", "return httpx.get(f'https://{item}.x.com/')")],
    ["a page looked up in a list", FAST("next: str = 'home'", "return RedirectResponse(settings.FRONTEND + PAGES.get(next, '/app'))")],
    ["url_for", FLASK("return redirect(url_for('order', id=request.args['id']))")],
    ["a path on this site", FLASK("return redirect('/user/' + request.args['id'])")],
    ["send_from_directory", FLASK("return send_from_directory('files', request.args['name'])")],
    ["secure_filename", FLASK("f = request.files['file']\nf.save(os.path.join('uploads', secure_filename(f.filename)))")],
    ["only the last part of a path", FLASK("return send_file(os.path.join('files', os.path.basename(request.args['n'])))")],
    ["one piece of the route's path", FAST("name: str", "return FileResponse(os.path.join(DIR, name))", "/f/{name}")],
    ["a name made here", FAST("file: UploadFile", "path = f'uploads/{uuid4().hex}.png'\nopen(path, 'wb').write(await file.read())")],
    ["an object from the database", FAST("item: str, db: Session = Depends(get_db)", "row = db.get(Hook, item)\nreturn httpx.get(row.url)")],
    ["a checkout session's own address", FLASK("s = stripe.checkout.Session.create(price=request.form['price'])\nreturn redirect(s.url)")],
    ["the same name in another function", `${FLASK("url = request.args['url']\nsave_later(url)")}\ndef job():\n    url = 'https://x.com/a'\n    return requests.get(url)\n`],
    ["settings FastAPI fills in", FAST("item: str, settings: Annotated[AppConfig, Depends(get_config)]", "return httpx.get(f'{settings.api_url}/v1/{item}')")],
    ["the same under a name", `ConfigDep = Annotated[AppConfig, Depends(get_config)]\nConf = Annotated[AppConfig, Depends(get_config)]\n${FAST("item: str, a: ConfigDep, b: Conf", "httpx.get(f'{a.api_url}/v1/{item}')\nreturn httpx.get(f'{b.api_url}/v1/{item}')")}`],
    ["a repository that saves", FLASK("item = request.get_json()\nrepo.save(item)\nuser_service.save(request.get_json())\nreturn 'ok'")],
    ["a form that saves", "def view(request):\n    form = F(request.POST)\n    form.save(request.POST['a'])\n"],
    ["a name cleaned under the same name", FLASK("filename = request.args['n']\nfilename = secure_filename(filename)\nreturn send_file(os.path.join('files', filename))")],
    ["a parameter cleaned under the same name", FAST("name: str", "name = os.path.basename(name)\nreturn FileResponse(os.path.join(DIR, name))")],
    ["a number under the same name", FLASK("n = request.args['n']\nn = int(n)\nreturn send_file(f'files/{n}.pdf')")],
    ["a name made here, with the file's extension", FLASK("f = request.files['file']\next = f.filename.rsplit('.', 1)[1]\nf.save(os.path.join('uploads', f'{uuid4().hex}.{ext}'))")],
    ["the same with %", FLASK("f = request.files['file']\next = f.filename.rsplit('.', 1)[1].lower()\nfilename = '%s.%s' % (uuid.uuid4().hex, ext)\nf.save(os.path.join('up', filename))")],
    ["the same with format()", FLASK("f = request.files['file']\next = f.filename.rsplit('.', 1)[1]\nf.save(os.path.join('up', '{}.{}'.format(uuid.uuid4().hex, ext)))")],
    ["a fixed address in the first place", `API = "https://api.example.com/v1/"\n${FLASK("return requests.get('{}{}'.format(API, request.args['p'])).text")}`],
    ["a fixed address given as text", FLASK("return requests.get('{}{}'.format('https://api.example.com/v1/', request.args['p'])).text")],
    ["the same with numbered places", FLASK("f = request.files['file']\next = os.path.splitext(f.filename)[1]\nname = '{0}{1}'.format(uuid.uuid4().hex, ext)\nf.save(os.path.join('up', name))")],
    ["the same with named places", FLASK("f = request.files['file']\next = os.path.splitext(f.filename)[1]\nf.save(os.path.join('up', '{name}{ext}'.format(ext=ext, name=uuid.uuid4().hex)))")],
    ["the same from a list of parts", FLASK("f = request.files['file']\nparts = f.filename.rsplit('.', 1)\nf.save(os.path.join('up', f'{uuid4().hex}.{parts[1]}'))")],
    ["a value behind a fixed host, by name", FLASK("return requests.get('https://{host}/x/{id}'.format(id=request.args['id'], host=HOST)).text")],
    ["the same with splitext", FLASK("f = request.files['file']\n_, ext = os.path.splitext(f.filename)\nf.save(os.path.join('up', uuid.uuid4().hex + ext))")],
    ["the same with two names", FLASK("f = request.files['file']\nbase, ext = f.filename.rsplit('.', 1)\nf.save(os.path.join('up', f'{uuid4().hex}.{ext}'))")],
    ["letters and digits only", FLASK("n = request.args['n']\nn = re.sub(r'[^a-zA-Z0-9_]', '', n)\nreturn send_file(os.path.join('files', n))")],
    ["a user FastAPI fills in", `class User(BaseModel):\n    url: str\n${FAST("item: str, user: Annotated[User, Security(get_user, scopes=['a'])]", "return requests.get(user.url).text")}`],
    ["a script with no request", "import sys, requests\nrequests.get(sys.argv[1])\nopen(sys.argv[2])\n"],
    ["words in a string or a comment", FLASK("# requests.get(request.args['u'])\nreturn \"requests.get(request.args['u'])\"")],
  ])("%s", (_, src) => expect(read(src)).toEqual({ cut: [], seen: "" }));
});

describe("a check", () => {
  const HOSTS = 'HOSTS = {"a.com", "b.com"}\n';
  const guarded = (cond, more = "", end = "return requests.get(url, allow_redirects=False).text") => HOSTS + FLASK(`url = request.args['url']\nu = urlparse(url)\n${more}if ${cond}:\n    raise ValueError('no')\n${end}`);
  it.each([
    ["a function it can't read", "open-redirect some", FLASK("to = request.args.get('next', '/')\nreturn redirect(to if is_safe_url(to) else '/')")],
    ["Django's own", "open-redirect some", "from django.shortcuts import redirect\ndef done(request):\n    to = request.GET.get('next')\n    if not url_has_allowed_host_and_scheme(to, allowed_hosts=None):\n        to = '/'\n    return redirect(to)\n"],
    ["is_relative_to", "path-traversal some", FLASK("p = (BASE / request.args['n']).resolve()\nif not p.is_relative_to(BASE):\n    abort(404)\nreturn send_file(p)")],
    ["a test for http only", "ssrf none", FLASK("url = request.args['u']\nif not url.startswith(('http://', 'https://')):\n    abort(400)\nreturn requests.get(url).text")],
    ["a check after the fetch", "ssrf none", FLASK("url = request.args['u']\nr = requests.get(url)\nif not is_allowed(url):\n    abort(400)\nreturn r.text")],
    ["a fixed list, and no redirects", "ssrf some", guarded("u.scheme != 'https' or u.hostname not in HOSTS")],
    ["the same with httpx", "ssrf some", guarded("u.hostname not in HOSTS", "", "with httpx.Client(timeout=5) as client:\n    return client.get(url).text")],
    ["the list, and redirects followed", "ssrf some", guarded("u.hostname not in HOSTS", "", "return requests.get(url).text")],
    ["httpx told to follow them", "ssrf some", guarded("u.hostname not in HOSTS", "", "with httpx.Client(follow_redirects=True) as client:\n    return client.get(url).text")],
    ["a check the visitor can turn off", "ssrf some", guarded("request.args.get('strict') and u.hostname not in HOSTS")],
    ["another address after the check", "ssrf some", guarded("u.hostname not in HOSTS", "", "url = request.args['b']\nreturn requests.get(url, allow_redirects=False).text")],
    ["a list that grows", "ssrf some", `${guarded("u.hostname not in HOSTS")}\ndef more(h):\n    HOSTS.add(h)\n`],
    ["a function it can't read, under the same name", "ssrf some", FLASK("url = request.args['u']\nurl = normalize_url(url)\nreturn requests.get(url).text")],
    ["a guard that rejects, before a path", "ssrf some", FLASK("p = request.args['p']\nif not p.startswith('/'):\n    abort(400)\nreturn requests.get(f'{settings.API}{p}').text")],
    ...[
      ["abspath(path).startswith", "if not os.path.abspath(path).startswith(BASE + os.sep):\n    abort(403)"],
      ["realpath(path).startswith", "if not os.path.realpath(path).startswith(os.path.realpath(BASE)):\n    abort(403)"],
      ["str(path.resolve()).startswith", "if not str(path.resolve()).startswith(str(BASE)):\n    abort(403)"],
      ["str(Path(path).resolve()).startswith", "if not str(Path(path).resolve()).startswith(str(BASE)):\n    abort(403)"],
      ["the folder in its parents", "if UP not in path.parents:\n    abort(403)"],
      ["the folder in the parents of Path(path)", "if UP not in Path(path).resolve().parents:\n    abort(403)"],
      ["relative_to in a try", "try:\n    path.relative_to(UP)\nexcept ValueError:\n    abort(403)"],
      ["a listing of the folder", "if n not in os.listdir(UP):\n    abort(404)"],
      ["a listing of the folder with a name", "files = os.listdir(UP)\nif n not in files:\n    abort(404)"],
      ["digits only", "if not n.isdigit():\n    abort(400)"],
      ["letters and digits only, as a check", "if not n.isalnum():\n    abort(400)"],
    ].map(([name, check]) => [name, "path-traversal some", FLASK(`n = request.args['n']\npath = os.path.join(BASE, n)\n${check}\nreturn send_file(path)`)]),
    ["re.sub under the same name", "ssrf some", FLASK("url = request.args['u']\nurl = re.sub(r'\\s', '', url)\nreturn requests.get(url).text")],
    ["quote that keeps the address whole", "ssrf some", FLASK("url = request.args['u']\nurl = quote(url, safe=':/?&=')\nreturn requests.get(url).text")],
    ["a method it can't read", "path-traversal some", FLASK("n = request.args['n']\nn = n.title()\nreturn send_file(n)")],
    ["an answer read in an f-string only", "ssrf some", FLASK("h = request.args['h']\nok = h if is_allowed_host(h) else 'a.com'\nreturn requests.get(f'https://{h}{ok}.x.com/').text")],
    ["an address that is only completed", "ssrf none", FLASK("url = request.args['u']\nif url.startswith('//'):\n    url = 'https:' + url\nreturn requests.get(url).text")],
    ["an answer that is only logged", "ssrf none", FLASK("url = request.args['u']\nok = is_allowed(url)\nprint(ok)\nreturn requests.get(url).text")],
    ["a list of what was fetched", "ssrf none", `from store import DOWNLOADED\n${FLASK("url = request.args['u']\nif url in DOWNLOADED:\n    return 'done'\nreturn requests.get(url).text")}`],
    ["a list by a name that says nothing", "ssrf some", `REGIONS = ("eu", "us")\n${FLASK("r = request.args['r']\nif r not in REGIONS:\n    abort(400)\nreturn requests.get(f'https://{r}.api.com/').text")}`],
    ["a list from another file", "ssrf some", `from config import REGIONS\n${FLASK("r = request.args['r']\nif r not in REGIONS:\n    abort(400)\nreturn requests.get(f'https://{r}.api.com/').text")}`],
    ["a pattern for the whole text", "ssrf some", FLASK("h = request.args['h']\nif not re.fullmatch(r'[a-z0-9-]+', h):\n    abort(400)\nreturn requests.get(f'https://{h}.api.com/').text")],
    ["one text that looks like a list", "ssrf none", `REGIONS = ("eu")\n${FLASK("r = request.args['r']\nif r not in REGIONS:\n    abort(400)\nreturn requests.get(f'https://{r}.api.com/').text")}`],
    ["a cache", "ssrf none", `CACHE = {}\n${FLASK("url = request.args['u']\nif url in CACHE:\n    return CACHE[url]\nreturn requests.get(url).text")}`],
    ["a test for an empty value", "ssrf none", FLASK("url = request.args.get('u')\nif url in ('', None):\n    abort(400)\nreturn requests.get(url).text")],
    ["words in a log line", "ssrf none", FLASK("url = request.args['u']\nlogger.info('is it safe (url)')\nreturn requests.get(url).text")],
    ["a check whose answer is thrown away", "ssrf none", FLASK("url = request.args['u']\nis_allowed(url)\nreturn requests.get(url).text")],
    ["a rate limit", "ssrf none", FLASK("url = request.args['u']\ncheck_rate_limit(request.remote_addr, url)\nreturn requests.get(url).text")],
    ["a check that raises", "ssrf some", FLASK("url = request.args['u']\nassert_public_url(url)\nreturn requests.get(url).text")],
    ["a check that only logs", "ssrf some", guarded("u.hostname not in HOSTS").replace("raise ValueError('no')", "print('no')")],
    ["a check inside another if", "ssrf some", HOSTS + FLASK("url = request.args['url']\nu = urlparse(url)\nif request.args.get('m'):\n    if u.hostname not in HOSTS:\n        raise ValueError('no')\nreturn requests.get(url, allow_redirects=False).text")],
  ])("%s", (_, want, src) => expect(read(src).seen).toBe(want));
});

// 2.7's first version called these "not fully checked", which exits 2 (review, 25 Dec 2026).
describe("a long, ordinary script is read whole", () => {
  const many = (n, line) => Array.from({ length: n }, (_, i) => line(i)).join("\n");
  const indent = (text) => text.split("\n").map((l) => `    ${l}`).join("\n");
  const url = many(1000, (i) => `url = BASE + "/v1/f${i}"\nr = requests.get(url)\nassert r.ok`);
  it.each([
    ["files opened one by one", many(1000, (i) => `path = os.path.join("data", "f${i}.txt")\nwith open(path) as f:\n    use(f.read())`)],
    ["calls one by one", `BASE = "https://a.com"\n${url}`],
    ["the same in main()", `BASE = "https://a.com"\ndef main():\n${indent(url)}`],
    ["the same in a loop", `BASE = "https://a.com"\nfor _ in range(3):\n${indent(url)}`],
    ["a client for each call", many(1000, (i) => `with httpx.Client() as c:\n    c.get("https://a.com/${i}")`)],
    ["a chain of ifs", many(1000, (i) => `if k == ${i}:\n    url = "https://a.com/${i}"\n    requests.get(url)`)],
    ["one name set in branches, read after each", many(300, (i) => `if k == ${i}:\n    url = "https://a.com/${i}"\nrequests.get(url)`)],
    ["a text cleaned step by step", `n = "a"\n${many(300, (i) => `n = n.replace("${i}", "")`)}\nopen(n)`],
  ])("%s", (_, src) => expect(read(`${IMPORTS}${src}\n`)).toEqual({ cut: [], seen: "" }));
});

it("reads a line of spaces in time", () => {
  const t = performance.now();
  read(FLASK(`n = request.args['n']\nif n in${" ".repeat(60_000)}x:\n    pass\nreturn send_file(n)`));
  expect(performance.now() - t).toBeLessThan(1000);
});

describe("the finding", () => {
  let dir;
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), "penthera-py-url-")); });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));
  it("says what happens, in Python's words", () => {
    writeFileSync(join(dir, "app.py"), FLASK("return send_file(request.args['name'])"));
    const [f, ...more] = scanCodeSinks(dir);
    expect(more).toEqual([]);
    expect([f.severity, f.confidence, f.pattern, f.file, f.line]).toEqual(["high", "likely", "path-traversal", "app.py", 12]);
    expect(f.remediation).toContain("send_from_directory");
  });
});

describe("a file written to slow it down", () => {
  const N = 60_000;
  const sink = `\n${FLASK("return requests.get(request.args['u']).text")}`;
  it.each([
    ["nested calls", `x = ${"str(".repeat(N / 4)}a${")".repeat(N / 4)}\nrequests.get(x)\n`],
    ["joined text", `x = ${"a + ".repeat(N / 4)}b\nrequests.get(x)\n`],
    ["a chain of names", `${Array.from({ length: N / 12 }, (_, i) => `a${i + 1} = a${i}`).join("\n")}\nrequests.get(a${N / 12})\n`],
    ["one name bound many times", `${"x = x.host\n".repeat(N / 11)}requests.get(x)\n`],
    ["many functions that call each other", `${Array.from({ length: N / 40 }, (_, i) => `def f${i}(u):\n    return f${i + 1}(u)`).join("\n")}\nrequests.get(f0(a))\n`],
    ["many sinks in one function", FLASK(`u = request.args['u']\n${"requests.get(u)\n".repeat(N / 17)}return 1`)],
    ["deep functions", `${Array.from({ length: 300 }, (_, i) => `${" ".repeat(i)}def f${i}(a):`).join("\n")}\n${" ".repeat(300)}requests.get(a)\n`],
    ["many fields in one text", `requests.get(f"${"{a}".repeat(N / 3)}")\n`],
    ["many host checks", `HOSTS = {"a.com"}\n${FLASK("u = urlparse(request.args['u'])\nif u.hostname not in HOSTS: raise ValueError()\nrequests.get(u.geturl())\n".repeat(5000))}`],
    ["one name written many times", FLASK(`u = request.args['u']\n${"u = u.strip()\n".repeat(N / 14)}requests.get(u)`)],
    ["many clients", `${"s = requests.Session()\ns.get(x)\n".repeat(N / 32)}`],
  ])("reads %s in time, and still says what it found or that it stopped", (_, text) => {
    const t = performance.now();
    const { cut, seen } = read(text + sink);
    expect(performance.now() - t).toBeLessThan(5000);
    expect(seen.includes("ssrf") || cut.length > 0).toBe(true);
  });
});
