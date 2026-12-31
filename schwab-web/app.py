"""Read-only Schwab dashboard. Every page and API requires an Auth0 login."""
import datetime
import os
import secrets
import threading
import time

import requests
import schwabdev
from auth0_server_python.auth_server.server_client import ServerClient
from auth0_server_python.auth_types import LogoutOptions
from auth0_server_python.store.abstract import AbstractDataStore
from dotenv import load_dotenv
from flask import Flask, after_this_request, g, jsonify, redirect, render_template, request

HERE = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(HERE, ".env"))

REQUIRED = ["AUTH0_DOMAIN", "AUTH0_CLIENT_ID", "AUTH0_CLIENT_SECRET", "AUTH0_SECRET",
            "APP_BASE_URL", "ALLOWED_EMAILS", "TOKENS_ENCRYPTION_KEY"]
missing = [name for name in REQUIRED if not os.getenv(name)]
if missing:
    raise SystemExit("Missing settings in .env: " + ", ".join(missing))

BASE_URL = os.environ["APP_BASE_URL"].rstrip("/")
ALLOWED_EMAILS = {e.strip().lower() for e in os.environ["ALLOWED_EMAILS"].split(",") if e.strip()}
SESSION_SECONDS = 12 * 60 * 60
CONNECT_SECONDS = 10 * 60
PUBLIC_ENDPOINTS = {"login", "callback", "logout"}

app = Flask(__name__)


# ---- Auth0 -----------------------------------------------------------------

class ServerStore(AbstractDataStore):
    """Keeps login data in memory; the browser only gets a random ID.

    Restarting the app signs everyone out. Run a single process.
    """

    def __init__(self, cookie_name, max_age):
        super().__init__({"secret": os.environ["AUTH0_SECRET"]})
        self.cookie_name = cookie_name
        self.max_age = max_age
        self.items = {}
        self.lock = threading.Lock()

    async def set(self, identifier, state, *_, **__):
        key = secrets.token_urlsafe(32)
        now = time.time()
        with self.lock:
            self.items = {k: v for k, v in self.items.items() if v[0] > now}
            self.items.pop(request.cookies.get(self.cookie_name), None)
            self.items[key] = (now + self.max_age, state)

        @after_this_request
        def apply(response):
            response.set_cookie(self.cookie_name, key, max_age=self.max_age, httponly=True,
                                samesite="Lax", secure=BASE_URL.startswith("https://"))
            return response

    async def get(self, identifier, options=None):
        expires, state = self.items.get(request.cookies.get(self.cookie_name), (0, None))
        return state if expires > time.time() else None

    async def delete(self, *_, **__):
        with self.lock:
            self.items.pop(request.cookies.get(self.cookie_name), None)

        @after_this_request
        def apply(response):
            response.delete_cookie(self.cookie_name)
            return response


sessions = ServerStore("session", SESSION_SECONDS)
transactions = ServerStore("login_tx", 5 * 60)


def auth0():
    return ServerClient(
        domain=os.environ["AUTH0_DOMAIN"],
        client_id=os.environ["AUTH0_CLIENT_ID"],
        client_secret=os.environ["AUTH0_CLIENT_SECRET"],
        redirect_uri=BASE_URL + "/callback",
        authorization_params={"scope": "openid profile email"},
        secret=os.environ["AUTH0_SECRET"],
        state_store=sessions,
        transaction_store=transactions,
    )


def is_allowed(user):
    """Only listed addresses, and only once Auth0 has verified them."""
    return user.get("email_verified") is True and (user.get("email") or "").lower() in ALLOWED_EMAILS


def message(text, status, link="/", label="Back"):
    return render_template("message.html", text=text, link=link, label=label), status


@app.before_request
async def require_login():
    if request.endpoint in PUBLIC_ENDPOINTS:
        return None
    is_api = request.path.startswith("/api/")
    user = await auth0().get_user()
    if not user:
        return (jsonify(error="Login required"), 401) if is_api else redirect("/login")
    if not is_allowed(user):
        if is_api:
            return jsonify(error="This account is not allowed"), 403
        return message("This account is not allowed, or its email address is not verified.",
                       403, "/logout", "Log out")
    g.user = user
    return None


@app.after_request
def security_headers(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.get("/login")
async def login():
    return redirect(await auth0().start_interactive_login())


@app.get("/callback")
async def callback():
    try:
        # Use the public URL: behind a proxy, request.url has the internal address
        await auth0().complete_interactive_login(url=BASE_URL + request.full_path)
    except Exception:
        app.logger.exception("Auth0 login failed")
        return message("Login failed. Please try again.", 400, "/login", "Log in")
    return redirect("/")


@app.get("/logout")
async def logout():
    return redirect(await auth0().logout(options=LogoutOptions(return_to=BASE_URL + "/")))


# ---- Schwab ----------------------------------------------------------------

class SchwabNotConnected(Exception):
    pass


class Schwab:
    """Wraps the Schwabdev client so its sign-in happens in the browser, not the console."""

    def __init__(self):
        self.lock = threading.RLock()  # Schwabdev clients are not thread-safe
        self.client = None
        self.code = None

    @property
    def configured(self):
        return bool(os.getenv("SCHWAB_APP_KEY") and os.getenv("SCHWAB_APP_SECRET"))

    def _get_client(self):
        if self.client is None:
            os.makedirs(os.path.join(HERE, "data"), exist_ok=True)
            self.client = schwabdev.Client(
                os.environ["SCHWAB_APP_KEY"], os.environ["SCHWAB_APP_SECRET"],
                BASE_URL + "/schwab/callback",
                tokens_db=os.path.join(HERE, "data", "tokens.db"),
                encryption=os.environ["TOKENS_ENCRYPTION_KEY"],
                call_on_auth=lambda url: self.code,  # None unless a sign-in is being completed
            )
        return self.client

    def connect(self, code):
        with self.lock:
            client = self._get_client()  # Before setting the code, which works only once
            self.code = code
            try:
                return client.update_tokens(force_refresh_token=True)
            finally:
                self.code = None

    def get(self, method, *args, **kwargs):
        """Calls a read-only Schwabdev method and returns its JSON."""
        with self.lock:
            if not self.configured:
                raise SchwabNotConnected
            client = self._get_client()
            if not client.tokens.access_token:
                raise SchwabNotConnected
            response = getattr(client, method)(*args, **kwargs)
        if response.status_code == 401:
            raise SchwabNotConnected
        response.raise_for_status()
        return response.json()


schwab = Schwab()


@app.get("/schwab/connect")
def schwab_connect():
    if not schwab.configured:
        return message("Add SCHWAB_APP_KEY and SCHWAB_APP_SECRET to .env, then restart the app.", 503)
    state = secrets.token_urlsafe(24)
    url = requests.Request("GET", "https://api.schwabapi.com/v1/oauth/authorize", params={
        "response_type": "code",
        "client_id": os.environ["SCHWAB_APP_KEY"],
        "redirect_uri": BASE_URL + "/schwab/callback",
        "state": state,
    }).prepare().url
    response = redirect(url)
    response.set_cookie("schwab_state", state, max_age=CONNECT_SECONDS, httponly=True,
                        samesite="Lax", secure=BASE_URL.startswith("https://"))
    return response


@app.get("/schwab/callback")
def schwab_callback():
    expected = request.cookies.get("schwab_state", "")
    code = request.args.get("code")
    if not expected or not code or not secrets.compare_digest(
            expected.encode(), request.args.get("state", "").encode()):
        return message("The Schwab sign-in was not started here or has expired. Please try again.", 400,
                       "/schwab/connect", "Connect Schwab")
    try:
        connected = schwab.connect(code)
    except Exception:
        app.logger.exception("Schwab sign-in failed")
        connected = False
    if not connected:
        return message("Schwab did not accept the sign-in. Please try again.", 502,
                       "/schwab/connect", "Connect Schwab")
    response = redirect("/")
    response.delete_cookie("schwab_state")
    return response


@app.errorhandler(SchwabNotConnected)
def handle_not_connected(_):
    return jsonify(error="Schwab is not connected. Open /schwab/connect to sign in."), 503


@app.errorhandler(requests.RequestException)
def handle_schwab_error(error):
    app.logger.error("Schwab request failed: %s", error)
    return jsonify(error="Schwab request failed"), 502


# ---- Pages and API ---------------------------------------------------------

@app.get("/")
def home():
    accounts, status = [], "connected"
    try:
        accounts = [a["securitiesAccount"] for a in schwab.get("account_details_all", fields="positions")]
    except SchwabNotConnected:
        status = "disconnected" if schwab.configured else "unconfigured"
    except requests.RequestException as error:
        app.logger.error("Schwab request failed: %s", error)
        status = "error"
    return render_template("index.html", user=g.user, accounts=accounts, status=status)


@app.get("/api/accounts")
def api_accounts():
    return jsonify(schwab.get("account_details_all", fields="positions"))


@app.get("/api/orders")
def api_orders():
    now = datetime.datetime.now(datetime.timezone.utc)
    return jsonify(schwab.get("account_orders_all", now - datetime.timedelta(days=30), now))


@app.get("/api/quotes")
def api_quotes():
    symbols = [s.strip().upper() for s in request.args.get("symbols", "").split(",") if s.strip()]
    if not 1 <= len(symbols) <= 50:
        return jsonify(error="Pass 1 to 50 symbols, e.g. ?symbols=AAPL,MSFT"), 400
    return jsonify(schwab.get("quotes", symbols))


if __name__ == "__main__":
    from waitress import serve
    port = int(os.getenv("PORT", "5000"))
    print(f"Listening on http://127.0.0.1:{port} for {BASE_URL}")
    serve(app, host="127.0.0.1", port=port)
