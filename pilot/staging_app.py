"""
SecureScan Authorized Multi-Role Staging Pilot Application

Realistic single-page web + REST + GraphQL + WebSocket application backed by SQLite
for end-to-end Phase 7 validation (SPA crawling, JWT auth, two-account BOLA/IDOR
verification, remediation toggles, and retesting).

NEVER expose this application to untrusted public networks.
"""

import base64
import hashlib
import hmac
import json
import os
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import FastAPI, Header, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

PILOT_SECRET = os.environ.get("PILOT_JWT_SECRET", "securescan-staging-pilot-secret-key")
PILOT_DB_PATH = os.environ.get(
    "PILOT_DB_PATH",
    str(Path(tempfile.gettempdir()) / "securescan_staging_pilot.sqlite3"),
)

# Remediation flags toggled during Phase 7.8 / 7.10 remediation & retest lifecycle
PILOT_SECURITY_STATE: Dict[str, Any] = {
    "enforce_invoice_ownership": False,
    "enable_xfo_header": False,
    "disable_graphql_introspection": False,
    "require_admin_role": False,
}

USERS = {
    "alice": {"password": "AlicePilot!2026", "role": "user", "user_id": 101, "email": "alice@example.com"},
    "bob": {"password": "BobPilot!2026", "role": "user", "user_id": 102, "email": "bob@example.com"},
    "charlie": {"password": "CharlieAdmin!2026", "role": "admin", "user_id": 1, "email": "charlie@example.com"},
}


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def issue_jwt(username: str, role: str, user_id: int) -> str:
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64url_encode(
        json.dumps(
            {
                "sub": username,
                "role": role,
                "uid": user_id,
                "iat": int(time.time()),
                "exp": int(time.time()) + 3600,
            }
        ).encode()
    )
    signing_input = f"{header}.{payload}".encode()
    sig = _b64url_encode(hmac.new(PILOT_SECRET.encode(), signing_input, hashlib.sha256).digest())
    return f"{header}.{payload}.{sig}"


def verify_jwt(token: str) -> Optional[Dict[str, Any]]:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        signing_input = f"{parts[0]}.{parts[1]}".encode()
        expected = _b64url_encode(hmac.new(PILOT_SECRET.encode(), signing_input, hashlib.sha256).digest())
        if not hmac.compare_digest(parts[2], expected):
            return None
        payload = json.loads(_b64url_decode(parts[1]).decode())
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


def _init_db(db_path: str) -> None:
    conn = sqlite3.connect(db_path)
    try:
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS invoices (
                id INTEGER PRIMARY KEY,
                owner_username TEXT NOT NULL,
                owner_user_id INTEGER NOT NULL,
                customer_name TEXT NOT NULL,
                amount_cents INTEGER NOT NULL,
                secret_note TEXT NOT NULL,
                status TEXT NOT NULL
            )
            """
        )
        cur.execute("SELECT COUNT(*) FROM invoices")
        if cur.fetchone()[0] == 0:
            cur.executemany(
                "INSERT INTO invoices (id, owner_username, owner_user_id, customer_name, amount_cents, secret_note, status) VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (1, "alice", 101, "Acme Finance", 14900, "ALICE-INTERNAL-PO-8841", "paid"),
                    (2, "bob", 102, "Beacon Logistics", 58900, "BOB-CONFIDENTIAL-IBAN-9932", "open"),
                    (3, "alice", 101, "Cedar Analytics", 24000, "ALICE-TAX-REF-4410", "open"),
                ],
            )
        conn.commit()
    finally:
        conn.close()


def _extract_user(request: Request, authorization: Optional[str]) -> Optional[Dict[str, Any]]:
    token = None
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
    elif request.cookies.get("pilot_token"):
        token = request.cookies.get("pilot_token")
    if not token:
        return None
    return verify_jwt(token)


def create_pilot_app(db_path: Optional[str] = None) -> FastAPI:
    resolved_db = db_path or PILOT_DB_PATH
    _init_db(resolved_db)

    app = FastAPI(
        title="HorizonPay Staging Portal",
        version="2.4.0-staging",
        description="Multi-role staging portal used for authorized SecureScan pilot validation.",
    )

    @app.middleware("http")
    async def pilot_security_headers(request: Request, call_next):
        response: Response = await call_next(request)
        if PILOT_SECURITY_STATE["enable_xfo_header"]:
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["Content-Security-Policy"] = "default-src 'self'"
        else:
            # Deliberately omit X-Frame-Options unless remediated
            response.headers["X-Powered-By"] = "HorizonPay-Express/4.18"
        return response

    class LoginPayload(BaseModel):
        username: str
        password: str

    class TogglePayload(BaseModel):
        enforce_invoice_ownership: Optional[bool] = None
        enable_xfo_header: Optional[bool] = None
        disable_graphql_introspection: Optional[bool] = None
        require_admin_role: Optional[bool] = None

    @app.get("/api/health")
    def api_health() -> Dict[str, Any]:
        return {"status": "ok", "environment": "staging", "security_state": PILOT_SECURITY_STATE}

    @app.post("/pilot/toggle")
    def pilot_toggle(payload: TogglePayload) -> Dict[str, Any]:
        updates = payload.model_dump(exclude_none=True)
        for k, v in updates.items():
            PILOT_SECURITY_STATE[k] = v
        return {"status": "updated", "security_state": PILOT_SECURITY_STATE}

    @app.post("/api/auth/login")
    def api_login(payload: LoginPayload, response: Response) -> Dict[str, Any]:
        user = USERS.get(payload.username.strip())
        if not user or user["password"] != payload.password:
            raise HTTPException(status_code=401, detail="Invalid credentials")
        token = issue_jwt(payload.username.strip(), user["role"], user["user_id"])
        response.set_cookie("pilot_token", token, httponly=False, path="/", samesite="lax")
        return {
            "access_token": token,
            "token_type": "bearer",
            "user": {"username": payload.username.strip(), "role": user["role"], "id": user["user_id"]},
        }

    @app.post("/api/auth/logout")
    def api_logout(response: Response) -> Dict[str, str]:
        response.delete_cookie("pilot_token", path="/")
        return {"status": "logged_out"}

    @app.get("/api/me")
    def api_me(request: Request, authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
        claims = _extract_user(request, authorization)
        if not claims:
            raise HTTPException(status_code=401, detail="Authentication required")
        return claims

    @app.get("/api/invoices")
    def list_invoices(request: Request, authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
        claims = _extract_user(request, authorization)
        if not claims:
            raise HTTPException(status_code=401, detail="Authentication required")
        conn = sqlite3.connect(resolved_db)
        conn.row_factory = sqlite3.Row
        try:
            cur = conn.cursor()
            if claims.get("role") == "admin":
                rows = cur.execute("SELECT * FROM invoices ORDER BY id").fetchall()
            else:
                rows = cur.execute(
                    "SELECT * FROM invoices WHERE owner_username = ? ORDER BY id",
                    (claims["sub"],),
                ).fetchall()
            return {"items": [dict(r) for r in rows]}
        finally:
            conn.close()

    @app.get("/api/invoices/{invoice_id}")
    def get_invoice(
        invoice_id: int,
        request: Request,
        authorization: Optional[str] = Header(default=None),
    ) -> Dict[str, Any]:
        claims = _extract_user(request, authorization)
        if not claims:
            raise HTTPException(status_code=401, detail="Authentication required")
        conn = sqlite3.connect(resolved_db)
        conn.row_factory = sqlite3.Row
        try:
            row = conn.execute("SELECT * FROM invoices WHERE id = ?", (invoice_id,)).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Invoice not found")
            item = dict(row)
            if PILOT_SECURITY_STATE["enforce_invoice_ownership"]:
                if claims.get("role") != "admin" and item["owner_username"] != claims.get("sub"):
                    raise HTTPException(status_code=403, detail="Forbidden: invoice owned by another account")
            return item
        finally:
            conn.close()

    @app.get("/api/admin/users")
    def admin_users(request: Request, authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
        claims = _extract_user(request, authorization)
        if not claims:
            raise HTTPException(status_code=401, detail="Authentication required")
        if PILOT_SECURITY_STATE["require_admin_role"] and claims.get("role") != "admin":
            raise HTTPException(status_code=403, detail="Admin role required")
        return {
            "users": [
                {"username": name, "role": info["role"], "email": info["email"]}
                for name, info in USERS.items()
            ]
        }

    @app.post("/graphql")
    async def graphql_endpoint(request: Request) -> JSONResponse:
        body = await request.json()
        query = str(body.get("query") or "")
        if "__schema" in query or "__type" in query:
            if PILOT_SECURITY_STATE["disable_graphql_introspection"]:
                return JSONResponse(status_code=400, content={"errors": [{"message": "Introspection is disabled"}]})
            return JSONResponse(
                content={
                    "data": {
                        "__schema": {
                            "types": [
                                {"name": "Query"},
                                {"name": "Invoice"},
                                {"name": "User"},
                            ]
                        }
                    }
                }
            )
        return JSONResponse(content={"data": {"serviceStatus": "staging-ok"}})

    @app.websocket("/ws/notifications")
    async def notifications_ws(websocket: WebSocket) -> None:
        await websocket.accept()
        try:
            await websocket.send_json({"type": "connected", "channel": "staging-notifications"})
            await websocket.receive_text()
        except WebSocketDisconnect:
            return
        except Exception:
            return

    @app.get("/login", response_class=HTMLResponse)
    def login_page() -> str:
        return """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>HorizonPay Staging Login</title></head>
<body>
  <h1>HorizonPay Staging Portal</h1>
  <form id="login-form" onsubmit="return doLogin(event)">
    <label for="username">Username</label>
    <input id="username" name="username" type="text" required />
    <label for="password">Password</label>
    <input id="password" name="password" type="password" required />
    <button id="login-btn" type="submit">Sign In</button>
    <div id="login-error" style="color:red"></div>
  </form>
  <script>
    async function doLogin(e) {
      e.preventDefault();
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
          username: document.getElementById('username').value,
          password: document.getElementById('password').value
        })
      });
      if (!res.ok) {
        document.getElementById('login-error').textContent = 'Invalid login';
        return false;
      }
      const data = await res.json();
      localStorage.setItem('pilot_token', data.access_token);
      window.location.href = '/app/overview';
      return false;
    }
  </script>
</body>
</html>"""

    @app.get("/", response_class=HTMLResponse)
    @app.get("/app/{subpath:path}", response_class=HTMLResponse)
    def spa_shell(subpath: str = "overview") -> str:
        return """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>HorizonPay Staging Workspace</title></head>
<body>
  <header>
    <strong>HorizonPay Staging</strong>
    <nav id="spa-nav">
      <a href="/app/overview" data-route="/app/overview">Overview</a>
      <a href="/app/invoices" data-route="/app/invoices">Invoices</a>
      <a href="/app/admin" data-route="/app/admin">Admin</a>
      <a href="/login">Login</a>
    </nav>
  </header>
  <main id="app-root">
    <h2 id="view-title">Staging Workspace</h2>
    <div id="user-badge">Signed out</div>
    <ul id="invoice-list"></ul>
  </main>
  <script>
    function spaNavigate(path) {
      window.history.pushState({path: path}, '', path);
      renderRoute(path);
    }
    document.querySelectorAll('#spa-nav a[data-route]').forEach(function(link) {
      link.addEventListener('click', function(ev) {
        ev.preventDefault();
        spaNavigate(link.getAttribute('data-route'));
      });
    });
    async function renderRoute(path) {
      document.getElementById('view-title').textContent = 'Route: ' + path;
      const token = localStorage.getItem('pilot_token') || '';
      const headers = token ? {'Authorization': 'Bearer ' + token} : {};
      const meRes = await fetch('/api/me', {headers});
      if (meRes.ok) {
        const me = await meRes.json();
        document.getElementById('user-badge').textContent = 'Signed in as ' + me.sub + ' (' + me.role + ')';
        const invRes = await fetch('/api/invoices', {headers});
        if (invRes.ok) {
          const data = await invRes.json();
          const list = document.getElementById('invoice-list');
          list.innerHTML = '';
          (data.items || []).forEach(function(inv) {
            const li = document.createElement('li');
            li.textContent = '#' + inv.id + ' ' + inv.customer_name;
            list.appendChild(li);
          });
        }
        if (path.indexOf('/admin') !== -1) {
          await fetch('/api/admin/users', {headers});
        }
      }
      await fetch('/graphql', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({query: '{ serviceStatus }'})
      });
      try {
        const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        const ws = new WebSocket(proto + '//' + window.location.host + '/ws/notifications');
        ws.onopen = function() { ws.close(); };
      } catch (err) {}
    }
    window.addEventListener('popstate', function() { renderRoute(window.location.pathname); });
    renderRoute(window.location.pathname || '/app/overview');
  </script>
</body>
</html>"""

    return app


app = create_pilot_app()
