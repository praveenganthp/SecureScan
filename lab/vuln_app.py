"""
Controlled Intentionally Vulnerable Local Lab Application for SecureScan Testing.
Bind strictly to 127.0.0.1 for local automated security verification only.
"""
import html
from typing import Dict

from fastapi import FastAPI, Form, Query, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

app = FastAPI(title="Acme Demo Portal (SecureScan Lab)", version="1.0.0")

# Runtime fix toggles so retest workflows can verify real fix -> retest -> fixed transitions
LAB_STATE: Dict[str, bool] = {
    "fix_headers": False,
    "fix_cors": False,
    "fix_xss": False,
    "fix_auth_api": False,
}


def _page_shell(title: str, body: str) -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>{html.escape(title)}</title>
  <style>
    body {{ font-family: Inter, -apple-system, sans-serif; margin: 0; background: #f8fafc; color: #0f172a; }}
    header {{ background: #1e293b; color: #fff; padding: 14px 24px; display: flex; justify-content: space-between; align-items: center; }}
    header a {{ color: #cbd5e1; text-decoration: none; margin-left: 16px; font-size: 14px; }}
    main {{ max-width: 880px; margin: 32px auto; background: #fff; padding: 28px; border-radius: 8px; border: 1px solid #e2e8f0; }}
    input, button {{ padding: 8px 12px; border-radius: 6px; border: 1px solid #cbd5e1; font-size: 14px; }}
    button {{ background: #4f46e5; color: #fff; border: none; cursor: pointer; }}
    .card {{ background: #f1f5f9; padding: 14px; border-radius: 6px; margin-top: 16px; }}
  </style>
</head>
<body>
  <header>
    <strong>Acme Demo Portal (Authorized Lab)</strong>
    <nav>
      <a href="/">Home</a>
      <a href="/about">About</a>
      <a href="/search?q=welcome">Search</a>
      <a href="/redirect?next=/about">Partner Link</a>
      <a href="/login">Sign In</a>
      <a href="/lab/controls">Fix Controls</a>
      <a href="/logout">Logout</a>
    </nav>
  </header>
  <main>{body}</main>
</body>
</html>"""


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response: Response = await call_next(request)
    if LAB_STATE["fix_headers"]:
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


@app.post("/lab/toggle")
def toggle_lab_fix(
    fix_headers: bool = False,
    fix_cors: bool = False,
    fix_xss: bool = False,
    fix_auth_api: bool = False,
):
    LAB_STATE["fix_headers"] = fix_headers
    LAB_STATE["fix_cors"] = fix_cors
    LAB_STATE["fix_xss"] = fix_xss
    LAB_STATE["fix_auth_api"] = fix_auth_api
    return LAB_STATE


@app.get("/lab/controls", response_class=HTMLResponse)
def lab_controls():
    return _page_shell(
        "Lab Remediation Controls",
        f"""
        <h1>Lab Remediation Controls</h1>
        <p>Toggle fixes below to simulate patching vulnerabilities in the target application, then click <strong>Retest</strong> in SecureScan.</p>
        <div class="card">
          <p>Current state: <code>{html.escape(str(LAB_STATE))}</code></p>
          <form method="post" action="/lab/controls/apply">
            <label><input type="checkbox" name="fix_headers" {'checked' if LAB_STATE['fix_headers'] else ''} /> Enable Security Headers (CSP, X-Content-Type-Options, X-Frame-Options)</label><br/><br/>
            <label><input type="checkbox" name="fix_cors" {'checked' if LAB_STATE['fix_cors'] else ''} /> Fix Permissive CORS Origin Reflection</label><br/><br/>
            <label><input type="checkbox" name="fix_xss" {'checked' if LAB_STATE['fix_xss'] else ''} /> Fix Unencoded Search Reflection</label><br/><br/>
            <label><input type="checkbox" name="fix_auth_api" {'checked' if LAB_STATE['fix_auth_api'] else ''} /> Require Auth Cookie on /api/items</label><br/><br/>
            <button type="submit">Apply Remediation Settings</button>
          </form>
        </div>
        """,
    )


@app.post("/lab/controls/apply")
def apply_lab_controls(
    fix_headers: bool = Form(False),
    fix_cors: bool = Form(False),
    fix_xss: bool = Form(False),
    fix_auth_api: bool = Form(False),
):
    LAB_STATE["fix_headers"] = fix_headers
    LAB_STATE["fix_cors"] = fix_cors
    LAB_STATE["fix_xss"] = fix_xss
    LAB_STATE["fix_auth_api"] = fix_auth_api
    return RedirectResponse(url="/lab/controls", status_code=303)


@app.get("/", response_class=HTMLResponse)
def index():
    return _page_shell(
        "Acme Demo Portal — Home",
        """
        <h1>SecureScan Local Lab App</h1>
        <p>This is a controlled local demo application running on <code>127.0.0.1</code> for testing SecureScan discovery, authenticated crawling, vulnerability scanning, PDF reporting, and retesting.</p>
        <div class="card">
          <strong>Test Credentials:</strong> Username <code>labuser</code> / Password <code>labpass123</code>
        </div>
        """,
    )


@app.get("/about", response_class=HTMLResponse)
def about():
    return _page_shell("About Acme Demo", "<h1>About Lab</h1><p>Authorized test application.</p>")


@app.get("/login", response_class=HTMLResponse)
def login_page():
    return _page_shell(
        "Acme Demo — Sign In",
        """
        <h1>Please sign in</h1>
        <form method="post" action="/login" style="display:flex;flex-direction:column;gap:10px;max-width:320px;">
          <input name="username" type="text" placeholder="Username (labuser)" />
          <input name="password" type="password" placeholder="Password (labpass123)" />
          <button type="submit">Log in</button>
        </form>
        """,
    )


@app.post("/login")
def login_submit(username: str = Form(...), password: str = Form(...)):
    if username == "labuser" and password == "labpass123":
        resp = RedirectResponse(url="/dashboard", status_code=303)
        # Intentionally omit HttpOnly/SameSite in lab mode for scanner verification
        resp.set_cookie(key="lab_session", value="authenticated-lab-token", httponly=False)
        return resp
    return HTMLResponse(_page_shell("Login Failed", "<p>Invalid credentials. Please sign in.</p>"), status_code=401)


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request):
    if request.cookies.get("lab_session") != "authenticated-lab-token":
        return HTMLResponse(_page_shell("Unauthorized", "<p>Please sign in to view dashboard</p>"), status_code=401)
    return _page_shell(
        "Authenticated Dashboard",
        """
        <h1>Welcome Lab User</h1>
        <p>Authenticated area discovered only after Playwright form login.</p>
        <ul>
          <li><a href="/profile">User Profile</a></li>
          <li><a href="/admin/reports">Admin Reports</a></li>
          <li><a href="/logout">Sign out</a></li>
        </ul>
        <script>
          fetch('/api/items').then(r => r.json()).catch(() => {});
          fetch('/api/orders/101').then(r => r.json()).catch(() => {});
        </script>
        """,
    )


@app.get("/profile", response_class=HTMLResponse)
def profile(request: Request):
    if request.cookies.get("lab_session") != "authenticated-lab-token":
        return HTMLResponse("Unauthorized", status_code=401)
    return _page_shell("User Profile", "<h1>Lab User Profile</h1><p>Account tier: Enterprise Demo</p>")


@app.get("/admin/reports", response_class=HTMLResponse)
def admin_reports(request: Request):
    if request.cookies.get("lab_session") != "authenticated-lab-token":
        return HTMLResponse("Unauthorized", status_code=401)
    return _page_shell("Lab Reports", "<h2>Internal Reports</h2><p>Quarterly operational summary.</p>")


@app.get("/search", response_class=HTMLResponse)
def search(q: str = Query(default="")):
    rendered = html.escape(q) if LAB_STATE["fix_xss"] else q
    return _page_shell("Search", f"<h1>Search</h1><p>Results for: {rendered}</p>")


@app.get("/redirect")
def open_redirect(next: str = Query(default="/about")):
    return RedirectResponse(url=next, status_code=302)


@app.get("/logout", response_class=HTMLResponse)
def logout():
    resp = HTMLResponse(_page_shell("Logged Out", "<p>Logged out.</p>"))
    resp.delete_cookie("lab_session")
    return resp


@app.get("/api/items")
def list_items(request: Request):
    if LAB_STATE["fix_auth_api"] and request.cookies.get("lab_session") != "authenticated-lab-token":
        return JSONResponse({"detail": "Authentication required"}, status_code=401)
    headers = {}
    origin = request.headers.get("origin")
    if origin and not LAB_STATE["fix_cors"]:
        headers["Access-Control-Allow-Origin"] = origin
        headers["Access-Control-Allow-Credentials"] = "true"
    elif origin and LAB_STATE["fix_cors"]:
        headers["Access-Control-Allow-Origin"] = "https://trusted.example.com"
    return JSONResponse({"items": [{"id": 1, "name": "Lab Record"}]}, headers=headers)


@app.get("/api/orders/{order_id}")
def get_order(order_id: int, request: Request):
    if request.cookies.get("lab_session") != "authenticated-lab-token":
        return JSONResponse({"detail": "Authentication required"}, status_code=401)
    return JSONResponse({"order_id": order_id, "status": "shipped", "owner": "labuser"})
