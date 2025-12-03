# app_xero.py
import os
import time
import secrets
from urllib.parse import urlencode
from flask import Flask, session, redirect, request, url_for, render_template, flash
import requests
from dotenv import load_dotenv
from flask import jsonify

load_dotenv()

app = Flask(__name__)
app.config.update(
    SESSION_COOKIE_NAME="xero_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",   # try "None" if still not working
    SESSION_COOKIE_SECURE=False      # allow over http://localhost
)

app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_urlsafe(16)

# ---- Xero OAuth client ----
XERO_CLIENT_ID = os.environ["XERO_CLIENT_ID"]
XERO_CLIENT_SECRET = os.environ["XERO_CLIENT_SECRET"]

AUTH_URL = "https://login.xero.com/identity/connect/authorize"
TOKEN_URL = "https://identity.xero.com/connect/token"
CONNECTIONS_URL = "https://api.xero.com/connections"
API_BASE = "https://api.xero.com/api.xro/2.0"

# Choose scopes based on what you plan to read
# Add/remove as needed (e.g., add 'accounting.reports.read' if using Reports endpoints)
OAUTH_SCOPES = "openid profile email offline_access accounting.transactions accounting.settings accounting.contacts"

# -------- Helpers --------
def _now() -> int:
    return int(time.time())

def _have_token() -> bool:
    return "access_token" in session and "tenant_id" in session

def _auth_headers(token: str, tenant_id: str, extra=None):
    h = {
        "Authorization": f"Bearer {token}",
        "Xero-tenant-id": tenant_id,
        "Accept": "application/json",
    }
    if extra:
        h.update(extra)
    return h

def _exchange_code_for_token(code: str):
    resp = requests.post(
        TOKEN_URL,
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": url_for("callback", _external=True),
        },
        auth=(XERO_CLIENT_ID, XERO_CLIENT_SECRET),
    )
    resp.raise_for_status()
    return resp.json()

def _refresh_token():
    """Refresh the access token if near expiry."""
    if "refresh_token" not in session:
        return
    resp = requests.post(
        TOKEN_URL,
        data={
            "grant_type": "refresh_token",
            "refresh_token": session["refresh_token"],
        },
        auth=(XERO_CLIENT_ID, XERO_CLIENT_SECRET),
    )
    resp.raise_for_status()
    tj = resp.json()
    session["access_token"] = tj["access_token"]
    # Xero may rotate refresh_token; always store the latest
    if "refresh_token" in tj:
        session["refresh_token"] = tj["refresh_token"]
    # store expiry (now + expires_in - small buffer)
    session["token_expiry"] = _now() + int(tj.get("expires_in", 1800)) - 30

def _ensure_fresh_token():
    if "token_expiry" in session and _now() >= session["token_expiry"]:
        _refresh_token()

def xero_get(path, params=None):
    _ensure_fresh_token()
    token = session["access_token"]
    tenant_id = session["tenant_id"]
    resp = requests.get(API_BASE + path, headers=_auth_headers(token, tenant_id), params=params)
    resp.raise_for_status()
    return resp.json()

# -------- Routes --------
@app.route("/")
def index():
    user = session.get("user")
    return render_template("index.html", user=user)

@app.route("/login")
def login():
    state = secrets.token_urlsafe(16)
    session['oauth_state'] = state

    # Force localhost instead of 127.0.0.1
    redirect_uri = url_for("callback", _external=True).replace("127.0.0.1", "localhost")

    params = {
        "response_type": "code",
        "client_id": XERO_CLIENT_ID,
        "redirect_uri": redirect_uri,
        "scope": OAUTH_SCOPES,
        "state": state,
    }

    auth_url = AUTH_URL + "?" + urlencode(params)
    print("DEBUG: Redirecting to ->", auth_url)
    print("DEBUG: Stored state ->", state)

    return redirect(auth_url)


@app.route("/callback")
def callback():
    error = request.args.get("error")
    if error:
        flash(error)
        return redirect(url_for("index"))

    code = request.args.get("code")
    state = request.args.get("state")

    print("DEBUG: code from Xero ->", code)
    print("DEBUG: state from Xero ->", state)
    print("DEBUG: session state ->", session.get("oauth_state"))

    if not code:
        return "Auth failed: Missing authorization code", 400

    if state != session.get("oauth_state"):
        return f"Auth failed: Invalid state (got {state}, expected {session.get('oauth_state')})", 400

    # Exchange code for token
    token_resp = requests.post(
        TOKEN_URL,
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": url_for("callback", _external=True).replace("127.0.0.1", "localhost"),
        },
        auth=(XERO_CLIENT_ID, XERO_CLIENT_SECRET)
    )

    print("DEBUG: token response status ->", token_resp.status_code)
    print("DEBUG: token response body ->", token_resp.text)

    if token_resp.status_code != 200:
        return f"Token exchange failed: {token_resp.text}", 400

    token_json = token_resp.json()
    access_token = token_json.get("access_token")
    refresh_token = token_json.get("refresh_token")

    if not access_token:
        return f"Failed to get access token: {token_json}", 400

    # Save tokens
    session['access_token'] = access_token
    session['refresh_token'] = refresh_token

    conn_resp = requests.get(
        "https://api.xero.com/connections",
        headers={"Authorization": f"Bearer {access_token}"}
    )
    if conn_resp.status_code != 200:
        return f"Failed to fetch tenant_id: {conn_resp.text}", 400

    conns = conn_resp.json()
    if not conns:
        return "No Xero connections found", 400

    tenant_id = conns[0]["tenantId"]
    session["tenant_id"] = tenant_id

    

    print("DEBUG: access_token stored in session")

    return redirect(url_for("profile"))

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))

@app.route("/profile")
def profile():
    if not _have_token():
        return redirect(url_for("index"))
    return render_template("profile.html", user=session)

# -------- Data Endpoints (≥6) --------
@app.route("/data/<kind>")
def data(kind):
    """
    Supported kinds:
      - organisation
      - accounts
      - contacts
      - invoices_recent            (last 10 by UpdatedDateUTC desc)
      - invoices_by_status         (requires ?status=AUTHORISED|PAID|DRAFT|SUBMITTED|DELETED|VOIDED)
      - payments_recent            (last 10 by UpdatedDateUTC desc)
      - bank_transactions_recent   (last 10 by UpdatedDateUTC desc)
      - journals_recent            (last 10 by JournalDate desc)
    """
    if not _have_token():
        return redirect(url_for("index"))

    

    try:
        if kind == "organisation":
            orgs = xero_get("/Organisation").get("Organisations", [])
            rows = []
            if orgs:
                o = orgs[0]
                rows = [
                    ("Name", o.get("Name")),
                    ("Legal Name", o.get("LegalName")),
                    ("CountryCode", o.get("CountryCode")),
                    ("BaseCurrency", o.get("BaseCurrency")),
                    ("OrganisationID", o.get("OrganisationID")),
                ]
            return render_template("data.html", title="Organisation", rows=rows)

        if kind == "accounts":
            # You can filter with params={"where": 'Status=="ACTIVE"'}
            acc = xero_get("/Accounts").get("Accounts", [])
            rows = [(a.get("Name"), a.get("Code")) for a in acc]
            return render_template("data.html", title=f"Accounts ({len(rows)})", rows=rows)

        if kind == "contacts":
            # Basic list of contacts
            cons = xero_get("/Contacts").get("Contacts", [])
            rows = [(c.get("Name"), c.get("EmailAddress")) for c in cons]
            return render_template("data.html", title=f"Contacts ({len(rows)})", rows=rows)

        if kind == "invoices_recent":
            # Order by UpdatedDateUTC desc and take first 10
            invs = xero_get("/Invoices", params={"order": "UpdatedDateUTC DESC"}).get("Invoices", [])
            invs = invs[:10]
            rows = [(
                i.get("InvoiceNumber"),
                f"{i.get('Total')}",
                i.get("Status"),
            ) for i in invs]
            return render_template("data.html", title="Invoices (Recent 10)", rows=rows)

        if kind == "invoices_by_status":
            status = request.args.get("status", "AUTHORISED")
            # Xero "where" filter example: Status=="AUTHORISED"
            where = f'Status=="{status}"'
            invs = xero_get("/Invoices", params={"where": where, "order": "UpdatedDateUTC DESC"}).get("Invoices", [])
            rows = [(
                i.get("InvoiceNumber"),
                f"{i.get('Total')}",
                i.get("Status"),
            ) for i in invs[:20]]
            return render_template("data.html", title=f"Invoices (Status={status})", rows=rows)

        if kind == "payments_recent":
            pays = xero_get("/Payments", params={"order": "UpdatedDateUTC DESC"}).get("Payments", [])
            pays = pays[:10]
            rows = [(
                p.get("PaymentID"),
                f"{(p.get('Amount'))}",
                (p.get("Date")),
            ) for p in pays]
            return render_template("data.html", title="Payments (Recent 10)", rows=rows)

        if kind == "bank_transactions_recent":
            bt = xero_get("/BankTransactions", params={"order": "UpdatedDateUTC DESC"}).get("BankTransactions", [])
            bt = bt[:10]
            rows = [(
                t.get("BankTransactionID"),
                t.get("Type"),
                f"{t.get('Total')}",
            ) for t in bt]
            return render_template("data.html", title="Bank Transactions (Recent 10)", rows=rows)

        

        return "Unknown kind", 400

    except requests.HTTPError as e:
        # Friendly error on API issues
        return render_template("data.html", title="Error", rows=[("Xero API Error", e.response.text)])




@app.route("/api/<kind>")
def api(kind):
    """
    JSON API version of /data/<kind> for Power BI, etc.
    """
    if not _have_token():
        return jsonify({"error": "Not authenticated"}), 401

    try:
        if kind == "organisation":
            orgs = xero_get("/Organisation").get("Organisations", [])
            if orgs:
                o = orgs[0]
                return jsonify({
                    "Name": o.get("Name"),
                    "LegalName": o.get("LegalName"),
                    "CountryCode": o.get("CountryCode"),
                    "BaseCurrency": o.get("BaseCurrency"),
                    "OrganisationID": o.get("OrganisationID"),
                })
            return jsonify({})

        if kind == "accounts":
            acc = xero_get("/Accounts").get("Accounts", [])
            return jsonify([
                {"Name": a.get("Name"), "Code": a.get("Code")}
                for a in acc
            ])

        if kind == "contacts":
            cons = xero_get("/Contacts").get("Contacts", [])
            return jsonify([
                {"Name": c.get("Name"), "EmailAddress": c.get("EmailAddress")}
                for c in cons
            ])

        if kind == "invoices_recent":
            invs = xero_get("/Invoices", params={"order": "UpdatedDateUTC DESC"}).get("Invoices", [])
            invs = invs[:10]
            return jsonify([
                {"InvoiceNumber": i.get("InvoiceNumber"),
                 "Total": i.get("Total"),
                 "Status": i.get("Status")}
                for i in invs
            ])

        if kind == "invoices_by_status":
            status = request.args.get("status", "AUTHORISED")
            where = f'Status=="{status}"'
            invs = xero_get("/Invoices", params={"where": where, "order": "UpdatedDateUTC DESC"}).get("Invoices", [])
            return jsonify([
                {"InvoiceNumber": i.get("InvoiceNumber"),
                 "Total": i.get("Total"),
                 "Status": i.get("Status")}
                for i in invs[:20]
            ])

        if kind == "payments_recent":
            pays = xero_get("/Payments", params={"order": "UpdatedDateUTC DESC"}).get("Payments", [])
            pays = pays[:10]
            return jsonify([
                {"PaymentID": p.get("PaymentID"),
                 "Amount": p.get("Amount"),
                 "Date": p.get("Date")}
                for p in pays
            ])

        if kind == "bank_transactions_recent":
            bt = xero_get("/BankTransactions", params={"order": "UpdatedDateUTC DESC"}).get("BankTransactions", [])
            bt = bt[:10]
            return jsonify([
                {"BankTransactionID": t.get("BankTransactionID"),
                 "Type": t.get("Type"),
                 "Total": t.get("Total")}
                for t in bt
            ])

       

        return jsonify({"error": "Unknown kind"}), 400

    except requests.HTTPError as e:
        return jsonify({
            "error": "Xero API Error",
            "details": e.response.text
        }), e.response.status_code


API_KEY="12345678qwerty"

@app.before_request
def check_api_key():
    if request.path.startswith("/api/"):
        auth_header = request.headers.get("Authorization")
        if auth_header != f"Bearer {API_KEY}":
            return jsonify({"error": "Unauthorized"}), 401


@app.route("/session")
def dump_session():
    return dict(session)

if __name__ == "__main__":
    app.run(debug=True, port=5001, host="localhost")
