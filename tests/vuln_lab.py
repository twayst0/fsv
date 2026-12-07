"""
The detection corpus — a deliberately vulnerable lab for testing FSV — every issue is implemented the way real code gets it wrong
(real SQLite with string-built queries, real Jinja2 render_template_string, …). Loopback only.

GROUND TRUTH lists what a scanner should find; everything else it reports is a false positive.
"""
import html
import json
import sqlite3
import sys

from aiohttp import web
from jinja2 import Environment

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.executescript("""
CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, price REAL, hidden INTEGER);
INSERT INTO products VALUES (1,'Shoe',49.9,0),(2,'Sock',4.5,0),(3,'Hat',19,0),(4,'Secret prototype',999,1);
CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT, pw TEXT);
INSERT INTO users VALUES (1,'admin@lab.test','x');
""")
JINJA = Environment()

GROUND_TRUTH = {
    "xss-html":       "/search?q=  reflected unescaped in HTML text",
    "xss-attr":       "/profile?name=  reflected into value=\"…\" without escaping quotes",
    "xss-js":         "/greet?who=  reflected inside a JS string",
    "sqli-error":     "/product?id=  string-built SQL, sqlite error printed",
    "sqli-boolean":   "/items?cat=  string-built SQL, no error shown (blind)",
    "ssti":           "/hello?name=  Jinja2 render of user input",
    "open-redirect":  "/out?url=  redirects anywhere",
    "env-exposed":    "/.env  served",
    "git-exposed":    "/.git/HEAD served",
    "backup-source":  "/config.php.bak  source served (needs full: crawled /config.php)",
    "dom-xss":        "/static/app.js  location.hash → innerHTML",
    "cors-creds":     "/api/me reflects Origin with credentials",
    "stack-trace":    "/crash  500 with Python traceback",
    "debug-console":  "(none)",
    "dir-listing":    "/files/  autoindex",
    "jwt-none":       "cookie token with alg none",
    "session-cookie": "session cookie without HttpOnly (+ XSS = attack path)",
    "csp-missing":    "no CSP (hardening)",
}

HOME = """<!doctype html><html><head><title>Lab</title><script src="/static/app.js"></script></head><body>
<a href="/search?q=shoes">search</a> <a href="/profile?name=bob">profile</a> <a href="/greet?who=bob">greet</a>
<a href="/product?id=1">product</a> <a href="/items?cat=1">items</a> <a href="/hello?name=bob">hello</a>
<a href="/out?url=/search">out</a> <a href="/api/me">me</a> <a href="/crash?x=1">crash</a> <a href="/files/">files</a>
<a href="/config.php">config</a> <a href="/safe?q=x">safe</a>
<form action="/search" method="get"><input name="q"></form>
</body></html>"""

JWT_NONE = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIiwicm9sZSI6InVzZXIifQ."


async def handler(request: web.Request) -> web.StreamResponse:
    p, q = request.path, request.query
    if p == "/":
        r = web.Response(text=HOME, content_type="text/html")
        r.set_cookie("session", "abc123", path="/")                       # no HttpOnly / Secure / SameSite
        r.set_cookie("token", JWT_NONE, path="/", httponly=True)
        return r
    if p == "/search":
        return web.Response(text=f"<html><h1>Results for {q.get('q', '')}</h1></html>", content_type="text/html")
    if p == "/profile":
        return web.Response(text=f'<html><input name="name" value="{q.get("name", "")}"></html>', content_type="text/html")
    if p == "/greet":
        who = q.get("who", "").replace("<", "&lt;")                      # "escapes" HTML but not the JS string quote
        return web.Response(text=f'<html><script>var who = "{who}"; document.title = who;</script></html>', content_type="text/html")
    if p == "/safe":                                                     # correctly escaped: must NOT be reported
        return web.Response(text=f"<html><p>{html.escape(q.get('q', ''))}</p></html>", content_type="text/html")
    if p == "/product":
        try:
            rows = DB.execute(f"SELECT name, price FROM products WHERE hidden=0 AND id = {q.get('id', '1')}").fetchall()
        except sqlite3.Error as e:
            return web.Response(text=f"<html>Database error: sqlite3.OperationalError: {e}</html>", status=500, content_type="text/html")
        return web.Response(text="<html>" + "".join(f"<p>{n} {pr}</p>" for n, pr in rows) + "</html>", content_type="text/html")
    if p == "/items":
        try:
            rows = DB.execute(f"SELECT name FROM products WHERE hidden=0 AND id = '{q.get('cat', '1')}'").fetchall()
        except sqlite3.Error:
            rows = []                                                    # blind: errors swallowed
        body = "".join(f"<tr><td>{html.escape(n)}</td><td>in stock, ships tomorrow, free returns</td></tr>" for (n,) in rows)
        return web.Response(text=f"<html><table>{body}</table><p>footer</p></html>", content_type="text/html")
    if p == "/hello":
        try:
            out = JINJA.from_string("<html><p>Hello " + q.get("name", "") + "</p></html>").render()
        except Exception as e:
            out = f"<html>template error {html.escape(str(e))}</html>"
        return web.Response(text=out, content_type="text/html")
    if p == "/out":
        raise web.HTTPFound(q.get("url", "/"))
    if p == "/api/me":
        origin = request.headers.get("Origin")
        h = {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true"} if origin else {}
        return web.Response(text=json.dumps({"email": "admin@lab.test"}), content_type="application/json", headers=h)
    if p == "/crash":
        tb = ('Traceback (most recent call last):\n  File "/srv/lab/app.py", line 88, in crash\n    1/0\n'
              "ZeroDivisionError: division by zero")
        return web.Response(text=f"<html><body><h1>Internal Server Error</h1><div>{tb}</div></body></html>", status=500, content_type="text/html")
    if p == "/files/":
        return web.Response(text='<html><head><title>Index of /files/</title></head><body><h1>Index of /files/</h1><pre>'
                                 '<a href="../">../</a>\n<a href="report.pdf">report.pdf</a>\n</pre></body></html>', content_type="text/html")
    if p == "/config.php":
        return web.Response(text="", status=200, content_type="text/html")
    if p == "/config.php.bak":
        return web.Response(text="<?php\n$db_password = 'Lab0ratorySecret!';\n", content_type="text/plain")
    if p == "/.env":
        return web.Response(text="APP_KEY=base64:abc\nDB_PASSWORD=Lab0ratorySecret!\n", content_type="text/plain")
    if p == "/.git/HEAD":
        return web.Response(text="ref: refs/heads/main\n", content_type="text/plain")
    if p == "/static/app.js":
        return web.Response(text="window.addEventListener('load', function () {\n  var box = document.getElementById('out');\n"
                                 "  box.innerHTML = decodeURIComponent(location.hash.slice(1));\n});\n",
                            content_type="application/javascript")
    return web.Response(status=404, text="<html>Not found</html>", content_type="text/html")


def make_app():
    app = web.Application()
    app.router.add_route("*", "/{t:.*}", handler)
    return app


if __name__ == "__main__":
    web.run_app(make_app(), host="127.0.0.1", port=int(sys.argv[1]) if len(sys.argv) > 1 else 8990)
