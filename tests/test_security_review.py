# SPDX-License-Identifier: AGPL-3.0-or-later
"""Regression tests for the December 2026 security review.

Each test states the safe behaviour; every one of them failed before its fix."""
import io
import os
import re
import tempfile
import threading
import time
from datetime import timedelta
from html import unescape
from urllib.parse import parse_qs, urlencode, urlparse

os.environ.update({
    "TG11_ENV": "test",
    "TG11_DATA_DIR": os.environ.get("TG11_DATA_DIR") or tempfile.mkdtemp(),
    "TG11_SECRET_KEY": "test-secret-0123456789",
    "TG11_ISSUER": "http://accounts.test",
    "TG11_COOKIE_SECURE": "false",
    "TG11_VAULT_KEY": os.environ.get("TG11_VAULT_KEY") or "dGcxMS10ZXN0LXZhdWx0LWtleS0zMi1ieXRlcyEhISE=",
})

import pyotp  # noqa: E402
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from joserfc import jwt as _jwt  # noqa: E402
from joserfc.jwk import KeySet  # noqa: E402
from sqlalchemy import select  # noqa: E402

from tg11 import accounts, mfa, oidc, payments, ratelimit, sms  # noqa: E402
from tg11.cli import main as cli  # noqa: E402
from tg11.config import settings  # noqa: E402
from tg11.models import ActionToken, Base, Consent, PaymentHold, PaymentMethod, SessionLocal, Token, User, UserSession, engine, ensure_schema, utcnow  # noqa: E402
from tg11.web import app  # noqa: E402

PW = "correct-horse-battery"
CB = "https://app.test/cb"


@pytest.fixture(autouse=True)
def fresh():
    Base.metadata.drop_all(engine)
    ensure_schema()
    mfa._attempts.clear()


@pytest.fixture
def client():
    with TestClient(app, base_url="http://accounts.test") as c:
        yield c


@pytest.fixture
def other():
    """A second browser, with its own cookies."""
    c = TestClient(app, base_url="http://accounts.test")
    yield c
    c.close()


@pytest.fixture
def mail(monkeypatch):
    sent = []
    monkeypatch.setattr(accounts, "send_mail", lambda to, subject, body: sent.append((to, subject, body)) or True)
    return sent


def _page_csrf(c, path):
    return re.search(r'name="csrf_token" value="([^"]+)"', c.get(path).text).group(1)


def _register(c, email="alice@example.com", username="alice"):
    r = c.post("/register", data={"email": email, "username": username, "password": PW, "password2": PW,
                                  "csrf_token": _page_csrf(c, "/register")}, follow_redirects=False)
    assert r.status_code == 303, r.text


def _login(c, identifier="alice", password=PW):
    return c.post("/login", data={"identifier": identifier, "password": password,
                                  "csrf_token": _page_csrf(c, "/login")}, follow_redirects=False)


def _user(username="alice"):
    with SessionLocal() as db:
        return db.scalar(select(User).where(User.username == username))


def _add_client(capsys, cid, *flags, scopes="openid profile email", redirect=CB):
    cli(["add-client", "--client-id", cid, "--name", cid.title(), "--application", cid, "--redirect", redirect,
         "--scopes", scopes, *flags])
    return re.search(r"client_secret=(\S+)", capsys.readouterr().out).group(1)


def _authorize(c, cid, scope="openid", **extra):
    return c.get("/oauth/authorize", params={"response_type": "code", "client_id": cid, "redirect_uri": CB, "scope": scope, **extra}, follow_redirects=False)


def _code(r):
    return parse_qs(urlparse(r.headers["location"]).query)["code"][0]


def _exchange(c, cid, secret, code, **extra):
    return c.post("/oauth/token", data={"grant_type": "authorization_code", "code": code, "redirect_uri": CB, **extra}, auth=(cid, secret))


def _link_in(mail, marker, to):
    body = [b for t, _s, b in mail if t == to and marker in b][-1]
    return urlparse(re.search(r"http://accounts\.test\S+", body).group(0)).path


class _Card(payments.PaymentProvider):
    info = payments.ProviderInfo("stripe", "Fake", "card", "available")

    def __init__(self):
        self.calls = []

    def authorize(self, method, amount, currency, description, reference):
        self.calls.append(("authorize", amount))
        return "pi_1"

    def capture(self, hold, amount):
        self.calls.append(("capture", amount))

    def release(self, hold):
        self.calls.append(("release", hold.id))


@pytest.fixture
def card(monkeypatch):
    fake = _Card()
    monkeypatch.setitem(payments.PROVIDERS, "stripe", fake)
    return fake


def _give_card(username="alice"):
    with SessionLocal() as db:
        u = db.scalar(select(User).where(User.username == username))
        db.add(PaymentMethod(user_id=u.id, provider="stripe", label="Visa 4242", external_customer_id="cus", external_method_id="pm", is_default=True))
        db.commit()
        return u.id


# --- 1. somebody else's click must not verify my address ---------------------------

def test_opening_the_verification_link_signed_out_does_not_verify(client, other, mail):
    """The attacker registers with the victim's address. The victim (or their
    mail scanner) opens the link. That must not mark the attacker's account as
    owning the address: applications auto-link on it."""
    _register(client, email="victim@example.com", username="attacker")
    other.get(_link_in(mail, "/verify/", "victim@example.com"))
    assert not _user("attacker").email_verified


def test_opening_an_email_change_link_signed_out_does_not_move_the_address(client, other, mail):
    _register(client, email="attacker@example.com", username="attacker")
    client.post("/account/email", data={"new_email": "victim@example.com", "password": PW, "csrf_token": _page_csrf(client, "/account")})
    other.get(_link_in(mail, "/email/confirm/", "victim@example.com"))
    u = _user("attacker")
    assert u.email == "attacker@example.com" and not u.email_verified


def test_the_owner_can_still_verify_from_any_browser(client, other, mail):
    _register(client)
    path = _link_in(mail, "/verify/", "alice@example.com")
    assert other.post(path, data={"password": "wrong-password", "csrf_token": _page_csrf(other, path)}).status_code == 403
    assert not _user().email_verified
    other.post(path, data={"password": PW, "csrf_token": _page_csrf(other, path)})
    assert _user().email_verified


def test_one_click_is_enough_when_signed_in(client, mail):
    _register(client)
    client.get(_link_in(mail, "/verify/", "alice@example.com"))
    assert _user().email_verified


# --- 2. client-credential APIs -------------------------------------------------------

def test_a_client_without_a_secret_cannot_use_the_backend_apis(client, capsys, card):
    _add_client(capsys, "spa", "--public", "--trusted", scopes="openid tg11.payments tg11.entitlements")
    _register(client)
    sub = _give_card()
    r = client.post("/api/v1/payments/holds", json={"sub": sub, "amount": 5000}, auth=("spa", ""))
    assert r.status_code == 401 and card.calls == []
    assert client.get(f"/api/v1/entitlements/{sub}", auth=("spa", "")).status_code == 401


def test_a_trusted_app_not_registered_for_payments_cannot_charge(client, capsys, card):
    """`trusted` skips the consent screen. It must not hand every first-party
    app every permission over every account."""
    secret = _add_client(capsys, "blog", "--trusted", scopes="openid profile email")
    _register(client)
    sub = _give_card()
    r = client.post("/api/v1/payments/holds", json={"sub": sub, "amount": 5000}, auth=("blog", secret))
    assert r.status_code == 403 and card.calls == []
    assert client.get(f"/api/v1/entitlements/{sub}", auth=("blog", secret)).status_code == 403
    assert client.post("/api/v1/entitlements/consume", json={"sub": sub, "key": "k"}, auth=("blog", secret)).status_code == 403


def test_a_registered_trusted_app_still_works(client, capsys, card):
    secret = _add_client(capsys, "shop", "--trusted", scopes="openid tg11.payments tg11.entitlements")
    _register(client)
    sub = _give_card()
    _approve(client, "shop", "openid tg11.payments")
    assert client.post("/api/v1/payments/holds", json={"sub": sub, "amount": 5000}, auth=("shop", secret)).status_code == 201
    assert client.get(f"/api/v1/entitlements/{sub}", auth=("shop", secret)).status_code == 200


# --- payments need the person's own approval, trusted app or not ----------------------

def _hold(c, cid, secret, sub):
    return c.post("/api/v1/payments/holds", json={"sub": sub, "amount": 5000}, auth=(cid, secret)).status_code


def _decide(c, cid, scope, decision, **extra):
    query = urlencode({"response_type": "code", "client_id": cid, "redirect_uri": CB, "scope": scope, **extra})
    return c.post("/oauth/authorize", data={"decision": decision, "query": query, "csrf_token": _page_csrf(c, "/account")}, follow_redirects=False)


def _approve(c, cid, scope):
    assert _decide(c, cid, scope, "allow").status_code == 303


def test_a_trusted_app_asks_once_before_it_can_charge(client, capsys, card):
    secret = _add_client(capsys, "shop", "--trusted", scopes="openid profile tg11.payments")
    _register(client)
    sub = _give_card()
    assert _hold(client, "shop", secret, sub) == 403 and card.calls == []

    assert _authorize(client, "shop", "openid profile").status_code == 302       # ordinary sign-in: still no page
    page = _authorize(client, "shop", "openid profile tg11.payments")
    assert page.status_code == 200 and "payment holds" in page.text
    assert "Your username" not in page.text                                      # only asks about payments
    assert _hold(client, "shop", secret, sub) == 403                             # seeing the page is not approving

    _approve(client, "shop", "openid profile tg11.payments")
    r = _authorize(client, "shop", "openid profile tg11.payments")
    assert r.status_code == 302 and "code=" in r.headers["location"]             # remembered
    assert _hold(client, "shop", secret, sub) == 201


def test_approving_one_app_does_not_approve_another(client, capsys, card):
    _add_client(capsys, "shop", "--trusted", scopes="openid tg11.payments")
    other_secret = _add_client(capsys, "blog", "--trusted", scopes="openid tg11.payments")
    _register(client)
    sub = _give_card()
    _approve(client, "shop", "openid tg11.payments")
    assert _hold(client, "blog", other_secret, sub) == 403 and card.calls == []


def test_not_now_signs_in_without_payments(client, capsys, card):
    secret = _add_client(capsys, "shop", "--trusted", scopes="openid tg11.payments")
    _register(client)
    sub = _give_card()
    r = _decide(client, "shop", "openid tg11.payments", "skip", state="s1", nonce="n1")
    r = client.get(r.headers["location"], follow_redirects=False)
    assert r.status_code == 302 and "state=s1" in r.headers["location"]
    tokens = _exchange(client, "shop", secret, _code(r)).json()
    assert tokens["scope"] == "openid"
    assert _hold(client, "shop", secret, sub) == 403 and card.calls == []


def test_not_now_does_not_ask_for_the_password_again(client, capsys):
    _add_client(capsys, "shop", "--trusted", scopes="openid tg11.payments")
    _register(client)
    asked = _authorize(client, "shop", "openid tg11.payments", prompt="login")
    login = asked.headers["location"]
    nxt = parse_qs(urlparse(login).query)["next"][0]
    r = client.post("/login", data={"identifier": "alice", "password": PW, "next": nxt, "csrf_token": _page_csrf(client, login)}, follow_redirects=False)
    page = client.get(r.headers["location"], follow_redirects=False)
    assert "Not now" in page.text
    r = _decide(client, "shop", "openid tg11.payments", "skip", prompt="login")
    r = client.get(r.headers["location"], follow_redirects=False)
    assert "code=" in r.headers["location"]


def test_not_now_is_no_way_around_the_page_for_other_apps(client, capsys):
    _add_client(capsys, "thirdparty", scopes="openid tg11.payments")
    _register(client)
    assert "error=access_denied" in _decide(client, "thirdparty", "openid tg11.payments", "skip").headers["location"]


def test_silent_sign_in_reports_the_missing_approval(client, capsys):
    _add_client(capsys, "shop", "--trusted", scopes="openid tg11.payments")
    _register(client)
    assert "error=consent_required" in _authorize(client, "shop", "openid tg11.payments", prompt="none").headers["location"]


@pytest.mark.parametrize("path,data", [("/connections/revoke", {"client_id": "shop"}), ("/account/consents/shop/revoke", {})])
def test_revoking_stops_new_charges(client, capsys, card, path, data):
    secret = _add_client(capsys, "shop", "--trusted", scopes="openid tg11.payments")
    _register(client)
    sub = _give_card()
    _approve(client, "shop", "openid tg11.payments")
    assert _hold(client, "shop", secret, sub) == 201
    client.post(path, data={**data, "csrf_token": _page_csrf(client, "/account")})
    assert _hold(client, "shop", secret, sub) == 403
    assert _authorize(client, "shop", "openid tg11.payments").status_code == 200  # asks again


def test_a_new_approval_does_not_restore_withdrawn_permissions(client, capsys, card):
    secret = _add_client(capsys, "thirdparty", scopes="openid tg11.payments")
    _register(client)
    sub = _give_card()
    _approve(client, "thirdparty", "openid tg11.payments")
    client.post("/connections/revoke", data={"client_id": "thirdparty", "csrf_token": _page_csrf(client, "/account")})
    _approve(client, "thirdparty", "openid")
    assert _hold(client, "thirdparty", secret, sub) == 403 and card.calls == []


def test_listing_payment_methods_needs_the_approval_too(client, capsys):
    secret = _add_client(capsys, "shop", "--trusted", scopes="openid tg11.payments")
    _register(client)
    _give_card()
    _approve(client, "shop", "openid tg11.payments")
    bearer = {"Authorization": "Bearer " + _exchange(client, "shop", secret, _code(_authorize(client, "shop", "openid tg11.payments"))).json()["access_token"]}
    assert client.get("/api/v1/payments/methods", headers=bearer).status_code == 200
    with SessionLocal() as db:
        db.scalar(select(Consent)).revoked_at = utcnow()
        db.commit()
    assert client.get("/api/v1/payments/methods", headers=bearer).status_code == 403


def test_credits_and_allowances_need_no_new_approval(client, capsys):
    secret = _add_client(capsys, "shop", "--trusted", scopes="openid tg11.entitlements")
    _register(client)
    assert client.get(f"/api/v1/entitlements/{_user().id}", auth=("shop", secret)).status_code == 200
    assert _authorize(client, "shop", "openid tg11.entitlements").status_code == 302


# --- 3. the consent page must describe what is granted --------------------------------

def test_repeated_parameters_cannot_smuggle_a_scope_past_the_consent_page(client, capsys):
    _add_client(capsys, "thirdparty", scopes="openid tg11.payments")
    _register(client)
    query = urlencode([("response_type", "code"), ("client_id", "thirdparty"), ("redirect_uri", CB),
                       ("scope", "openid tg11.payments"), ("scope", "openid")])
    page = client.get("/oauth/authorize?" + query, follow_redirects=False)
    shown = "payment holds" in page.text
    client.post("/oauth/authorize", data={"decision": "allow", "query": query, "csrf_token": _page_csrf(client, "/account")}, follow_redirects=False)
    with SessionLocal() as db:
        c = db.scalar(select(Consent))
    assert c is None or shown or "tg11.payments" not in c.scope


# --- 4. guessing ----------------------------------------------------------------------

def test_password_guessing_is_limited(client, monkeypatch):
    monkeypatch.setattr(accounts, "verify_password", lambda pw, h: False)
    monkeypatch.setattr(accounts, "hash_password", lambda pw: "x")
    codes = [_login(client, "alice", f"wrong-password-{i}").status_code for i in range(15)]
    assert codes[0] == 401 and codes[-1] == 429


def test_the_right_password_is_not_locked_out_by_success(client, other):
    _register(client)
    for _ in range(12):
        other.cookies.clear()
        assert _login(other).status_code == 303


def test_parallel_two_factor_guesses_cannot_beat_the_limit(client, monkeypatch):
    _register(client)
    with SessionLocal() as db:
        u = db.scalar(select(User))
        _d, secret, _uri = mfa.provision(db, u)
        mfa.confirm(db, u, pyotp.TOTP(secret).now())
        db.commit()
    checked, barrier = [], threading.Barrier(12)

    def slow_check(device, code):
        checked.append(code)
        time.sleep(0.2)
        return False

    monkeypatch.setattr(mfa, "_verify_totp", slow_check)

    def guess():
        with SessionLocal() as db:
            u = db.scalar(select(User))
            barrier.wait()
            with pytest.raises(mfa.MFAError):
                mfa.verify(db, u, "123456")

    threads = [threading.Thread(target=guess) for _ in range(12)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(checked) <= mfa.MAX_ATTEMPTS


def test_one_code_signs_in_once_even_in_parallel(client):
    _register(client)
    with SessionLocal() as db:
        u = db.scalar(select(User))
        device, secret, _uri = mfa.provision(db, u)
        device.confirmed_at = utcnow()
        db.commit()
    code = pyotp.TOTP(secret).now()
    with SessionLocal() as a, SessionLocal() as b:
        first, second = mfa.device_for(a, a.scalar(select(User))), mfa.device_for(b, b.scalar(select(User)))
        ok = [mfa._verify_totp(first, code)]
        a.commit()
        ok.append(mfa._verify_totp(second, code))
        b.commit()
    assert ok == [True, False]


def test_reset_mail_cannot_be_used_to_flood_an_inbox(client, mail):
    _register(client)
    mail.clear()
    csrf = _page_csrf(client, "/account")
    for _ in range(10):
        r = client.post("/password/forgot", data={"email": "alice@example.com", "csrf_token": csrf})
        assert "on its way" in r.text       # never reveals that it stopped
    assert len(mail) <= 3


def test_text_message_codes_cannot_be_guessed(client, monkeypatch):
    sent = []
    monkeypatch.setattr(sms, "send_sms", lambda to, body: sent.append(body[-6:]) or True)
    _register(client)
    csrf = _page_csrf(client, "/account")
    client.post("/account/phone", data={"phone": "+15551234567", "csrf_token": csrf})
    for i in range(10):
        client.post("/account/phone/verify", data={"code": f"{(int(sent[0]) + 1 + i) % 10**6:06d}", "csrf_token": csrf})
    client.post("/account/phone/verify", data={"code": sent[0], "csrf_token": csrf})
    assert _user().phone_verified_at is None


def test_text_messages_are_limited(client, monkeypatch):
    sent = []
    monkeypatch.setattr(sms, "send_sms", lambda to, body: sent.append(to) or True)
    _register(client)
    csrf = _page_csrf(client, "/account")
    for i in range(12):
        client.post("/account/phone", data={"phone": f"+1555123456{i % 10}", "csrf_token": csrf})
    assert len(sent) <= 5


def test_refused_text_messages_do_not_use_up_the_shared_budget(client, monkeypatch):
    monkeypatch.setattr(type(settings), "sms_configured", property(lambda self: True))
    monkeypatch.setattr(sms, "send_sms", lambda to, body: True)
    _register(client)
    csrf = _page_csrf(client, "/account")
    for _ in range(12):
        client.post("/account/phone", data={"phone": "+15551234567", "csrf_token": csrf})
    assert len(ratelimit.SMS_TOTAL._hits[""]) == ratelimit.SMS_NUMBER.attempts


# --- 5. recovering an account really recovers it ----------------------------------------

def test_a_password_reset_cancels_other_outstanding_links(client, other, mail):
    _register(client)
    client.post("/account/email", data={"new_email": "attacker@example.com", "password": PW, "csrf_token": _page_csrf(client, "/account")})
    for _ in range(2):
        other.post("/password/forgot", data={"email": "alice@example.com", "csrf_token": _page_csrf(other, "/password/forgot")})
    resets = [urlparse(re.search(r"http://accounts\.test\S+", b).group(0)).path for _t, _s, b in mail if "/password/reset/" in b]
    new = "a-brand-new-password"
    other.post(resets[0], data={"password": new, "password2": new, "csrf_token": _page_csrf(other, resets[0])})
    with SessionLocal() as db:
        live = [t.action for t in db.scalars(select(ActionToken).where(ActionToken.used_at.is_(None))) if t.action in ("change_email", "reset_password")]
    assert live == []


def test_cancelling_an_email_change_kills_its_link(client, mail):
    _register(client)
    csrf = _page_csrf(client, "/account")
    client.post("/account/email", data={"new_email": "new@example.com", "password": PW, "csrf_token": csrf})
    client.post("/account/email/cancel", data={"csrf_token": csrf})
    client.get(_link_in(mail, "/email/confirm/", "new@example.com"))
    assert _user().email == "alice@example.com"


def test_a_rejected_new_password_does_not_burn_the_reset_link(client, other, mail):
    _register(client)
    client = other
    client.post("/password/forgot", data={"email": "alice@example.com", "csrf_token": _page_csrf(client, "/password/forgot")})
    path = _link_in(mail, "/password/reset/", "alice@example.com")
    csrf = _page_csrf(client, path)
    assert client.post(path, data={"password": "short", "password2": "short", "csrf_token": csrf}).status_code == 400
    r = client.post(path, data={"password": "long-enough-now", "password2": "long-enough-now", "csrf_token": csrf}, follow_redirects=False)
    assert r.status_code == 303


def test_the_reset_link_works_while_signed_in(client, mail):
    _register(client)
    client.post("/password/forgot", data={"email": "alice@example.com", "csrf_token": _page_csrf(client, "/password/forgot")})
    path = _link_in(mail, "/password/reset/", "alice@example.com")
    r = client.post(path, data={"password": "long-enough-now", "password2": "long-enough-now", "csrf_token": _page_csrf(client, path)}, follow_redirects=False)
    assert r.status_code == 303


def test_a_code_from_a_signed_out_session_is_worthless(client, capsys):
    secret = _add_client(capsys, "shop", "--trusted")
    _register(client)
    code = _code(_authorize(client, "shop"))
    client.post("/logout", data={"csrf_token": _page_csrf(client, "/account")})
    assert _exchange(client, "shop", secret, code).status_code == 400


# --- 6. tokens -----------------------------------------------------------------------------

def test_replaying_a_code_revokes_the_tokens_it_minted(client, capsys):
    secret = _add_client(capsys, "shop", "--trusted")
    _register(client)
    code = _code(_authorize(client, "shop"))
    access = _exchange(client, "shop", secret, code).json()["access_token"]
    assert _exchange(client, "shop", secret, code).status_code == 400
    assert client.get("/oauth/userinfo", headers={"Authorization": f"Bearer {access}"}).status_code == 401


def test_revoking_a_refresh_token_revokes_its_access_token(client, capsys):
    secret = _add_client(capsys, "shop", "--trusted", scopes="openid offline_access")
    _register(client)
    tok = _exchange(client, "shop", secret, _code(_authorize(client, "shop", "openid offline_access"))).json()
    client.post("/oauth/revoke", data={"token": tok["refresh_token"]}, auth=("shop", secret))
    assert client.get("/oauth/userinfo", headers={"Authorization": f"Bearer {tok['access_token']}"}).status_code == 401


def test_a_verifier_without_a_challenge_is_refused(client, capsys):
    secret = _add_client(capsys, "shop", "--trusted")
    _register(client)
    assert _exchange(client, "shop", secret, _code(_authorize(client, "shop")), code_verifier="v" * 64).status_code == 400


@pytest.mark.skipif(not hasattr(time, "tzset"), reason="needs tzset")
def test_auth_time_is_right_whatever_timezone_the_server_is_in(client, capsys, monkeypatch):
    """A naive UTC datetime read as local time puts auth_time hours in the
    future west of Greenwich, so 'signed in within 5 minutes' is always true."""
    secret = _add_client(capsys, "shop", "--trusted")
    _register(client)
    monkeypatch.setenv("TZ", "America/Chicago")
    time.tzset()
    try:
        tok = _exchange(client, "shop", secret, _code(_authorize(client, "shop"))).json()["id_token"]
        keys = KeySet.import_key_set(client.get("/oauth/jwks.json").json())
        claims = _jwt.decode(tok, keys, algorithms=["RS256"]).claims
        assert abs(claims["auth_time"] - time.time()) < 60
    finally:
        monkeypatch.delenv("TZ")
        time.tzset()


def test_a_suspended_account_is_out(client, other, capsys):
    secret = _add_client(capsys, "shop", "--trusted")
    _register(client)
    access = _exchange(client, "shop", secret, _code(_authorize(client, "shop"))).json()["access_token"]
    with SessionLocal() as db:
        db.scalar(select(User)).state = "suspended"
        db.commit()
    assert _login(other).status_code == 401
    assert client.get("/account", follow_redirects=False).headers.get("location", "").startswith("/login")
    assert client.get("/oauth/userinfo", headers={"Authorization": f"Bearer {access}"}).status_code == 401


# --- 7. money ---------------------------------------------------------------------------------

@pytest.mark.parametrize("amount", [0, -5, "abc"])
def test_capture_refuses_a_nonsense_amount(client, capsys, card, amount):
    secret = _add_client(capsys, "shop", "--trusted", scopes="openid tg11.payments")
    _register(client)
    sub = _give_card()
    _approve(client, "shop", "openid tg11.payments")
    hid = client.post("/api/v1/payments/holds", json={"sub": sub, "amount": 5000}, auth=("shop", secret)).json()["id"]
    quiet = TestClient(app, base_url="http://accounts.test", raise_server_exceptions=False)
    r = quiet.post(f"/api/v1/payments/holds/{hid}/capture", json={"amount": amount}, auth=("shop", secret))
    assert r.status_code == 400 and [c for c in card.calls if c[0] == "capture"] == []


def test_a_paypal_approval_can_only_be_finished_by_the_browser_that_gave_it(client, monkeypatch):
    """The attacker starts a setup and sends the approval link to the victim.
    The attacker knows the setup token, so the token alone must not be enough."""
    seen = {}

    def paypal(method, path, body=None):
        if path == "/v3/vault/setup-tokens":
            seen["return_url"] = body["payment_source"]["paypal"]["experience_context"]["return_url"]
            return {"id": "SETUP-1", "links": [{"rel": "approve", "href": "https://paypal.test/approve?token=SETUP-1"}]}
        return {"id": "TOKEN-1", "customer": {"id": "C"}, "payment_source": {"paypal": {"email_address": "victim@example.com"}}}

    provider = payments.PayPalProvider()
    monkeypatch.setattr(provider, "_req", paypal)
    monkeypatch.setitem(payments.PROVIDERS, "paypal", provider)
    monkeypatch.setattr(settings, "PAYPAL_CLIENT_ID", "x")
    monkeypatch.setattr(settings, "PAYPAL_CLIENT_SECRET", "x")
    _register(client, username="attacker")
    page = client.post("/wallet/add/paypal", data={"csrf_token": _page_csrf(client, "/account")}).text
    client.get("/wallet/paypal/complete?approval_token_id=SETUP-1")
    with SessionLocal() as db:
        assert db.scalar(select(PaymentMethod)) is None
    back = urlparse(seen["return_url"])
    state = parse_qs(back.query).get("state", [""])[0]
    assert state and state not in unescape(page)          # the initiator is never shown it
    r = client.get(f"{back.path}?{back.query}&approval_token_id=SETUP-1", follow_redirects=False)
    assert "msg=PayPal" in r.headers["location"]
    r = client.get(f"{back.path}?{back.query}&approval_token_id=SETUP-1", follow_redirects=False)
    assert "err=" in r.headers["location"]                 # once


def test_stripe_is_only_asked_about_setup_intents(client, monkeypatch):
    asked = []
    provider = payments.StripeProvider()
    monkeypatch.setattr(provider, "_req", lambda m, p, d=None: asked.append(p) or {})
    monkeypatch.setitem(payments.PROVIDERS, "stripe", provider)
    _register(client)
    client.get("/wallet/stripe/complete", params={"setup_intent": "../payment_intents/pi_1"})
    assert asked == []


# --- 8. staying up ------------------------------------------------------------------------------

def test_checking_a_client_secret_does_not_stop_the_server(client, capsys, monkeypatch):
    """PBKDF2 takes a good fraction of a second. On the event loop that is a
    fraction of a second in which nobody anywhere can sign in."""
    _add_client(capsys, "shop", "--trusted")
    where = []
    monkeypatch.setattr(oidc, "verify_password", lambda *a: where.append(threading.current_thread().name) or False)
    client.post("/oauth/token", data={"grant_type": "authorization_code"}, auth=("shop", "wrong"))
    client.post("/api/v1/entitlements/consume", json={}, auth=("shop", "wrong"))
    assert len(where) == 2 and all("worker" in n.lower() for n in where), where


def test_mail_is_sent_after_the_database_is_released(client, monkeypatch):
    """SQLite has one writer. Holding it through a 20-second SMTP timeout
    stops every sign-in on every application."""
    _register(client)
    free = []

    def slow_mail(to, subject, body):
        import sqlite3

        con = sqlite3.connect(engine.url.database, timeout=0.2)
        try:
            con.execute("BEGIN IMMEDIATE")
            con.rollback()
            free.append(True)
        except sqlite3.OperationalError:
            free.append(False)
        finally:
            con.close()
        return True

    monkeypatch.setattr(accounts, "send_mail", slow_mail)
    csrf = _page_csrf(client, "/account")
    client.post("/password/forgot", data={"email": "alice@example.com", "csrf_token": csrf})
    client.post("/account/email/resend-verification", data={"csrf_token": csrf})
    client.post("/account/email", data={"new_email": "new@example.com", "password": PW, "csrf_token": csrf})
    assert free and all(free), free


def test_a_huge_picture_in_a_small_file_is_refused_before_it_is_unpacked(client):
    from PIL import Image

    buf = io.BytesIO()
    Image.new("1", (9000, 9000)).save(buf, "PNG")
    assert len(buf.getvalue()) < 100_000
    _register(client)
    r = client.post("/account/avatar", data={"csrf_token": _page_csrf(client, "/account")}, files={"file": ("a.png", buf.getvalue(), "image/png")}, follow_redirects=False)
    assert r.status_code == 400


# --- 9. secrets --------------------------------------------------------------------------------------

def test_undelivered_mail_and_texts_do_not_put_live_links_in_the_log(monkeypatch, caplog):
    monkeypatch.setattr(settings, "SMTP_HOST", "")
    monkeypatch.setattr(settings, "TG11_ENV", "production")
    accounts.send_mail("alice@example.com", "reset", "http://accounts.test/password/reset/SECRETTOKEN")
    sms.send_sms("+15551234567", "Your TG11 verification code is 987654")
    assert "SECRETTOKEN" not in caplog.text and "987654" not in caplog.text


def test_the_example_signing_secret_is_refused_in_production():
    from tg11.config import Settings

    for bad in ("change-me", "dev-insecure", ""):
        with pytest.raises(Exception):
            Settings(TG11_ENV="production", TG11_SECRET_KEY=bad).check()
    Settings(TG11_ENV="production", TG11_SECRET_KEY="x" * 40).check()
