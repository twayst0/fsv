"""
A well-built, ordinary website with NO real vulnerabilities — the false-positive corpus.

Everything on it is the kind of thing real sites do and naive scanners flag: an analytics cookie readable by JS,
third-party tag-manager scripts (which cannot use SRI), a minified first-party bundle containing i18n strings like
`password:"Password"`, a public Firebase key, DOM code that uses innerHTML and location in *unrelated* statements,
a tech blog with a Python traceback inside <pre><code>, a page that mentions "Ruby on Rails", a newsletter form that
posts to a third party, a public read-only JSON API with `Access-Control-Allow-Origin: *`, a same-site-only redirect,
canonical links built from the Host header, correct output escaping everywhere, and a standard robots.txt.

A scanner run against it should report (almost) nothing above INFO; tests/test_false_positives.py enforces that.
"""
from __future__ import annotations

import html
import json

from aiohttp import web

CSP = ("default-src 'self'; script-src 'self' https://www.googletagmanager.com 'nonce-r4nd0m'; style-src 'self'; "
       "img-src 'self' data: https://www.google-analytics.com; connect-src 'self' https://www.google-analytics.com; "
       "frame-ancestors 'none'; base-uri 'self'; object-src 'none'; form-action 'self' https://example.us1.list-manage.com")
SECURE_HEADERS = {
    "Content-Security-Policy": CSP, "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin", "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    "Server": "nginx", "Cache-Control": "no-cache",
}

BUNDLE = (
    '!function(){"use strict";var i18n={en:{login:"Sign in",password:"Password",passwordHint:"Enter your password",'
    'forgotPassword:"Forgot password?",secret:"Secret Santa",token:"Gift token"}};'
    'var firebaseConfig={apiKey:"AIzaSyDkF3xY0Q1-w7m9VqRzPq6c2KxLmN8oTbU",authDomain:"shop-demo.firebaseapp.com",projectId:"shop-demo"};'
    # DOM code: innerHTML with a constant, location read elsewhere in the same (minified) line
    'function r(e){var t=document.getElementById("app");t.innerHTML="<div class=\\"spinner\\"></div>",'
    'window.__route=location.pathname,e&&e()}'
    'function n(){var e=new URLSearchParams(location.search).get("tab")||"home";document.title="Shop · "+e,'
    'document.getElementById("tab").textContent=e}'
    'function o(e){var t=document.createElement("div");return t.innerHTML=e.replace(/[&<>"]/g,""),t}'
    'var mapbox="pk.eyJ1Ijoic2hvcGRlbW8iLCJhIjoiY2xmYWtlMDAwMDAwMDN0bWZ0ZmZ0ZmZ0ZiJ9.Zm9vYmFyYmF6cXV4cXV1eHF1dXg";'
    'r(n)}();'
)

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{title}</title>
<link rel="canonical" href="http://{host}{path}">
<script async src="https://www.googletagmanager.com/gtag/js?id=G-TEST123" nonce="r4nd0m"></script>
<script src="/static/js/main.3f2a1c.js" nonce="r4nd0m"></script>
</head><body>
<nav><a href="/">Home</a> <a href="/blog/debugging-python">Blog</a> <a href="/about">About</a> <a href="/search?q=shoes">Search</a>
<a href="/login">Sign in</a> <a href="/products">Products</a> <a href="/go?next=/products">Shop now</a>
<a href="/api/products">API</a> <a href="/catalog?id=1&amp;sort=price">Catalog</a> <a href="/contact">Contact</a>
<a href="/account/back?redirect=/account">Back</a></nav>
<main>{body}</main>
<footer>Questions? Write to <a href="mailto:hello@shop.example">hello@shop.example</a>.
<form action="https://example.us1.list-manage.com/subscribe/post?u=abc" method="post">
<input type="email" name="EMAIL" placeholder="you@example.com"><button>Subscribe</button></form>
<!-- footer v3 --></footer></body></html>"""

BLOG = """<article><h1>Reading a Python traceback</h1><p>When something breaks you will see this:</p>
<pre><code>Traceback (most recent call last):
  File "app.py", line 12, in &lt;module&gt;
    main()
ZeroDivisionError: division by zero</code></pre>
<p>A Java stack trace: starts with <code>java.lang.NullPointerException</code> — read it from the top.</p></article>"""

ABOUT = """<h1>About us</h1><p>We started in 2015. Our first store ran on Ruby on Rails; today we use Python.
Our office network is boring: 10.0.0.0/8 is not something we would ever show you.</p>
<p>Release 10.12.3.4 of our app fixed the cart.</p>"""

LOGIN = """<h1>Sign in</h1><form method="post" action="/login">
<input type="hidden" name="csrf_token" value="b4c0f2e1a9d84e6f">
<input name="email" type="email" autocomplete="username"><input name="password" type="password" autocomplete="current-password">
<button>Sign in</button></form>"""


def _page(request, title, body, status=200, extra_headers=None):
    text = PAGE.format(title=html.escape(title), host=request.host, path=request.path, body=body)
    headers = {**SECURE_HEADERS, **(extra_headers or {})}
    return web.Response(text=text, status=status, content_type="text/html", headers=headers)


async def handler(request: web.Request) -> web.StreamResponse:
    p, q = request.path, request.query
    if p == "/":
        resp = _page(request, "Shop", "<h1>Welcome</h1><p>Shoes, shirts, socks.</p>")
        resp.set_cookie("session", "s3ss10n", httponly=True, samesite="Lax", path="/")
        resp.set_cookie("_ga", "GA1.1.123456789.1700000000", path="/", max_age=63072000)
        resp.set_cookie("theme", "dark", path="/", samesite="Lax")
        return resp
    if p == "/blog/debugging-python":
        return _page(request, "Reading a Python traceback", BLOG)
    if p == "/about":
        return _page(request, "About", ABOUT)
    if p == "/search":
        return _page(request, "Search", f"<h1>Results for {html.escape(q.get('q', ''))}</h1><p>No products found.</p>")
    if p == "/login":
        if request.method == "POST":
            return web.Response(status=403, text="forbidden")
        return _page(request, "Sign in", LOGIN)
    if p == "/products":
        return _page(request, "Products", "<ul><li><a href='/products/1'>Shoe</a></li><li><a href='/products/2'>Sock</a></li></ul>")
    if p.startswith("/products/"):
        pid = p.rsplit("/", 1)[-1]
        if not pid.isdigit():
            return _page(request, "Not found", "<h1>Not found</h1>", status=404)
        return _page(request, f"Product {pid}", f"<h1>Product {pid}</h1><p>Lovely.</p>")
    if p == "/go":                                                 # only same-site relative paths are followed
        nxt = q.get("next", "/")
        if not nxt.startswith("/") or nxt.startswith("//") or "\\" in nxt:
            nxt = "/"
        raise web.HTTPFound(nxt)
    if p == "/catalog":                                            # numeric id only; anything else is a clean 404
        cid = q.get("id", "")
        if not cid.isdigit():
            return _page(request, "Not found", "<h1>Not found</h1>", status=404)
        sort = q.get("sort", "name") if q.get("sort") in ("name", "price") else "name"
        return _page(request, "Catalog", f"<h1>Catalog {cid}</h1><p>Sorted by {sort}.</p>"
                     f"<input name='sort' value=\"{html.escape(q.get('sort', ''))}\">")
    if p == "/contact":
        if request.method == "POST":
            return web.Response(status=403, text="forbidden")
        return _page(request, "Contact", '<form method="post" action="/contact"><input type="hidden" name="csrfmiddlewaretoken" '
                     'value="Xy12abQ9"><textarea name="msg"></textarea><button>Send</button></form>')
    if p == "/account/back":                                       # relative same-site redirect only
        dest = q.get("redirect", "/")
        raise web.HTTPFound(dest if dest.startswith("/") and not dest.startswith("//") else "/")
    if p == "/api/products":                                       # public, read-only, no cookies
        return web.Response(text=json.dumps([{"id": 1, "name": "Shoe"}]), content_type="application/json",
                            headers={"Access-Control-Allow-Origin": "*", "X-Content-Type-Options": "nosniff"})
    if p == "/static/js/main.3f2a1c.js":
        return web.Response(text=BUNDLE, content_type="application/javascript", headers={"X-Content-Type-Options": "nosniff"})
    if p == "/robots.txt":
        return web.Response(text="User-agent: *\nDisallow: /admin/\nDisallow: /cart/\nSitemap: /sitemap.xml\n", content_type="text/plain")
    if p == "/sitemap.xml":
        return web.Response(text="<urlset><url><loc>http://%s/</loc></url><url><loc>http://%s/about</loc></url></urlset>"
                            % (request.host, request.host), content_type="application/xml")
    if p == "/.well-known/security.txt":
        return web.Response(text="Contact: mailto:security@shop.example\nExpires: 2030-01-01T00:00:00Z\n", content_type="text/plain")
    return _page(request, "Not found", "<h1>Page not found</h1>", status=404)


def make_app() -> web.Application:
    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", handler)
    return app


if __name__ == "__main__":                                         # python tests/benign_site.py → http://127.0.0.1:8977
    web.run_app(make_app(), host="127.0.0.1", port=8977)
