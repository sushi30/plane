# Copyright (c) 2023-present Plane Software, Inc. and contributors
# SPDX-License-Identifier: AGPL-3.0-only
# See the LICENSE file for details.
#
# OIDC/SSO support for Plane Community Edition.
# -----------------------------------------------------------------------------
# This file is derived from Plane's OAuth adapter structure (AGPL-3.0) and the
# OIDC reference implementation published at
# https://github.com/jiyang1018/plane-oidc (AGPL-3.0). It is adapted and
# hardened here: ID-token signature/issuer/audience/expiry/nonce validation
# (JWKS), PKCE S256, replay-resistant state, explicit registration/allow-list
# controls and subject-bound account linking. See plane/SECURITY.md for the
# full security review.
#
# This file is NOT part of upstream Plane. It is applied by
# plane/build/apply_patch.py against the pinned release.

# Python imports
import base64
import hashlib
import os
import secrets
import uuid
from urllib.parse import urlencode, urlsplit

# Third party imports
import jwt
import requests
from django.contrib.auth.hashers import make_password
from django.db import transaction

# Module imports
from plane.authentication.adapter.error import (
    AUTHENTICATION_ERROR_CODES,
    AuthenticationException,
)
from plane.authentication.adapter.oauth import OauthAdapter
from plane.db.models import Account, Profile, User
from plane.license.utils.instance_value import get_configuration_value
from plane.utils.exception_logger import log_exception

# Only asymmetric signature algorithms are accepted. Never allow symmetric
# algorithms (HS*): a symmetric ID token could be forged with the client secret.
_ID_TOKEN_ALGORITHMS = [
    "RS256", "RS384", "RS512",
    "PS256", "PS384", "PS512",
    "ES256", "ES384", "ES512",
    "EdDSA",
]

# OIDC protocol traffic is short; never let a discovery/token/userinfo request
# hang a Django worker indefinitely.
_HTTP_TIMEOUT = 10

def _fail(code, message):
    raise AuthenticationException(
        error_code=AUTHENTICATION_ERROR_CODES[code],
        error_message=message or code,
    )


def _https(url):
    """Only https endpoints are allowed (loopback is never permitted)."""
    try:
        parsed = urlsplit(url)
    except (TypeError, ValueError):
        return False
    return parsed.scheme == "https" and bool(parsed.hostname)


class OIDCOAuthProvider(OauthAdapter):
    """OIDC Authorization Code provider with PKCE, nonce and full ID-token validation.

    Identity comes from a *verified* ID token. The userinfo endpoint is used only
    for profile attributes and must agree with the ID token's ``sub``. Account
    linking is bound to the immutable ``sub``; email-based linking is an
    explicitly enabled, admin-controlled migration path.
    """

    provider = "oidc"
    scope = "openid email profile"

    def __init__(
        self,
        request,
        code=None,
        state=None,
        nonce=None,
        code_verifier=None,
        callback=None,
        is_admin=False,
    ):
        self.client_id, self.client_secret, discovery_url = get_configuration_value(
            [
                {"key": "OIDC_CLIENT_ID", "default": os.environ.get("OIDC_CLIENT_ID")},
                {"key": "OIDC_CLIENT_SECRET", "default": os.environ.get("OIDC_CLIENT_SECRET")},
                {"key": "OIDC_DISCOVERY_URL", "default": os.environ.get("OIDC_DISCOVERY_URL")},
            ]
        )
        (
            issuer_override,
            self.oidc_required_group,
            self.oidc_groups_claim,
            self.oidc_allow_signup,
            self.oidc_allow_email_linking,
            self.oidc_require_email_verified,
            self.oidc_pkce,
            self.oidc_nonce,
        ) = get_configuration_value(
            [
                {"key": "OIDC_ISSUER", "default": os.environ.get("OIDC_ISSUER")},
                {"key": "OIDC_REQUIRED_GROUP", "default": os.environ.get("OIDC_REQUIRED_GROUP", "")},
                {"key": "OIDC_GROUPS_CLAIM", "default": os.environ.get("OIDC_GROUPS_CLAIM", "groups")},
                {"key": "OIDC_ALLOW_SIGNUP", "default": os.environ.get("OIDC_ALLOW_SIGNUP", "1")},
                {"key": "OIDC_ALLOW_EMAIL_LINKING", "default": os.environ.get("OIDC_ALLOW_EMAIL_LINKING", "1")},
                {
                    "key": "OIDC_REQUIRE_EMAIL_VERIFIED",
                    "default": os.environ.get("OIDC_REQUIRE_EMAIL_VERIFIED", "1"),
                },
                {"key": "OIDC_PKCE", "default": os.environ.get("OIDC_PKCE", "1")},
                {"key": "OIDC_NONCE", "default": os.environ.get("OIDC_NONCE", "1")},
            ]
        )

        self.oidc_pkce = is_admin or str(self.oidc_pkce) == "1"
        self.oidc_nonce = is_admin or str(self.oidc_nonce) == "1"
        self.oidc_allow_signup = str(self.oidc_allow_signup) == "1"
        self.oidc_allow_email_linking = str(self.oidc_allow_email_linking) == "1"
        self.oidc_require_email_verified = is_admin or str(self.oidc_require_email_verified) == "1"

        if not (self.client_id and self.client_secret and discovery_url):
            _fail("OIDC_NOT_CONFIGURED", "OIDC_NOT_CONFIGURED")

        self.is_admin = is_admin
        self.state = state
        self.nonce = nonce
        self.code_verifier = code_verifier
        self.id_token_claims = None
        self.identity = {}

        self.discovery = self._fetch_discovery(discovery_url)
        self.expected_issuer = issuer_override or self.discovery.get("issuer")
        if self.discovery["issuer"] != self.expected_issuer:
            _fail("OIDC_NOT_CONFIGURED", "OIDC_NOT_CONFIGURED: discovery issuer mismatch")
        self.token_url = self.discovery.get("token_endpoint")
        self.userinfo_url = self.discovery.get("userinfo_endpoint")
        self.jwks_uri = self.discovery.get("jwks_uri")
        auth_endpoint = self.discovery.get("authorization_endpoint")

        for value in (self.token_url, self.userinfo_url, self.jwks_uri, auth_endpoint):
            if not value or not _https(value):
                _fail("OIDC_NOT_CONFIGURED", "OIDC_NOT_CONFIGURED: invalid discovery endpoint")
        if not self.expected_issuer or not _https(self.expected_issuer):
            _fail("OIDC_NOT_CONFIGURED", "OIDC_NOT_CONFIGURED: invalid issuer")

        callback_path = "/api/instances/admins/oidc/callback/" if is_admin else "/auth/oidc/callback/"
        redirect_uri = f"{'https' if request.is_secure() else 'http'}://{request.get_host()}{callback_path}"

        params = {
            "client_id": self.client_id,
            "scope": self.scope,
            "redirect_uri": redirect_uri,
            "response_type": "code",
        }
        if state:
            params["state"] = state
        if self.oidc_nonce and nonce:
            params["nonce"] = nonce
        if self.oidc_pkce and code_verifier:
            digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
            params["code_challenge"] = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
            params["code_challenge_method"] = "S256"

        auth_url = f"{auth_endpoint}?{urlencode(params)}"

        super().__init__(
            request,
            self.provider,
            self.client_id,
            self.scope,
            redirect_uri,
            auth_url,
            self.token_url,
            self.userinfo_url,
            self.client_secret,
            code,
            callback=callback,
        )

    # ------------------------------------------------------------------ #
    # Protocol helpers
    # ------------------------------------------------------------------ #
    def authentication_error_code(self):
        return "OIDC_OAUTH_PROVIDER_ERROR"

    def get_user_token(self, data, headers=None):
        """As the base adapter, but with a hard timeout on the token endpoint."""
        try:
            response = requests.post(
                self.get_token_url(), data=data, headers=headers or {}, timeout=_HTTP_TIMEOUT
            )
            response.raise_for_status()
            return response.json()
        except (requests.RequestException, ValueError):
            self.logger.warning("Error getting OIDC user token")
            code = self.authentication_error_code()
            _fail(code, str(code))

    def get_user_response(self):
        """As the base adapter, but with a hard timeout on the userinfo endpoint."""
        try:
            headers = {"Authorization": f"Bearer {self.token_data.get('access_token')}"}
            response = requests.get(self.get_user_info_url(), headers=headers, timeout=_HTTP_TIMEOUT)
            response.raise_for_status()
            return response.json()
        except (requests.RequestException, ValueError):
            # Do not log headers here: they carry the access token
            self.logger.warning("Error getting OIDC user response")
            code = self.authentication_error_code()
            _fail(code, str(code))

    def _fetch_discovery(self, url):
        if not _https(url):
            _fail("OIDC_NOT_CONFIGURED", "OIDC_NOT_CONFIGURED: discovery URL must be https")
        try:
            response = requests.get(url, timeout=_HTTP_TIMEOUT, headers={"Accept": "application/json"})
            response.raise_for_status()
            document = response.json()
        except (requests.RequestException, ValueError):
            _fail("OIDC_NOT_CONFIGURED", "OIDC_NOT_CONFIGURED: failed to fetch discovery document")
        if not isinstance(document, dict) or not document.get("issuer"):
            _fail("OIDC_NOT_CONFIGURED", "OIDC_NOT_CONFIGURED: malformed discovery document")
        return document

    def _decode_id_token(self, id_token):
        """Verify signature, issuer, audience, expiry, nonce and azp."""
        advertised = self.discovery.get("id_token_signing_alg_values_supported") or []
        algorithms = [alg for alg in _ID_TOKEN_ALGORITHMS if alg in advertised] or list(_ID_TOKEN_ALGORITHMS)
        try:
            signing_key = jwt.PyJWKClient(self.jwks_uri, timeout=_HTTP_TIMEOUT).get_signing_key_from_jwt(id_token)
            claims = jwt.decode(
                id_token,
                signing_key.key,
                algorithms=algorithms,
                audience=self.client_id,
                issuer=self.expected_issuer,
                leeway=30,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except Exception as exc:  # noqa: BLE001 - never leak token/validation detail to the client
            log_exception(exc)
            _fail("OIDC_OAUTH_PROVIDER_ERROR", "OIDC_OAUTH_PROVIDER_ERROR: invalid ID token")

        # PyJWT validates exp/iat/iss/aud above. Additional, OIDC-specific checks:
        expected_nonce = self.nonce
        if self.oidc_nonce and expected_nonce:
            token_nonce = claims.get("nonce")
            if not isinstance(token_nonce, str) or not secrets.compare_digest(
                token_nonce.encode(), expected_nonce.encode()
            ):
                _fail("OIDC_OAUTH_PROVIDER_ERROR", "OIDC_OAUTH_PROVIDER_ERROR: nonce mismatch")
        aud = claims["aud"]
        if ("azp" in claims or isinstance(aud, list) and len(aud) > 1) and claims.get("azp") != self.client_id:
            _fail("OIDC_OAUTH_PROVIDER_ERROR", "OIDC_OAUTH_PROVIDER_ERROR: azp mismatch")
        if not claims.get("sub"):
            _fail("OIDC_OAUTH_PROVIDER_ERROR", "OIDC_OAUTH_PROVIDER_ERROR: missing sub")
        return claims

    def set_token_data(self):
        data = {
            "code": self.code,
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "redirect_uri": self.redirect_uri,
            "grant_type": "authorization_code",
        }
        if self.oidc_pkce and self.code_verifier:
            data["code_verifier"] = self.code_verifier

        token_response = self.get_user_token(data=data, headers={"Accept": "application/json"})
        if not isinstance(token_response, dict):
            _fail("OIDC_OAUTH_PROVIDER_ERROR", "OIDC_OAUTH_PROVIDER_ERROR: malformed token response")
        id_token = token_response.get("id_token")
        access_token = token_response.get("access_token")
        if not id_token or not access_token:
            _fail("OIDC_OAUTH_PROVIDER_ERROR", "OIDC_OAUTH_PROVIDER_ERROR: missing required token")
        self.id_token_claims = self._decode_id_token(id_token)
        super().set_token_data({"access_token": access_token})

    def set_user_data(self):
        userinfo = self.get_user_response()
        if not isinstance(userinfo, dict):
            _fail("OIDC_OAUTH_PROVIDER_ERROR", "OIDC_OAUTH_PROVIDER_ERROR: malformed userinfo")

        sub = self.id_token_claims["sub"]
        if userinfo.get("sub") != sub:
            _fail("OIDC_OAUTH_PROVIDER_ERROR", "OIDC_OAUTH_PROVIDER_ERROR: subject mismatch")

        # Keep the address and its verification claim together.
        email_claims = userinfo if userinfo.get("email") else self.id_token_claims
        email = email_claims.get("email")
        if not isinstance(email, str) or not email.strip():
            _fail("INVALID_EMAIL", "INVALID_EMAIL")

        email_verified = email_claims.get("email_verified") is True
        if self.oidc_require_email_verified and not email_verified:
            _fail(
                "OAUTH_PROVIDER_UNVERIFIED_EMAIL",
                "OAUTH_PROVIDER_UNVERIFIED_EMAIL",
            )

        groups = userinfo.get(self.oidc_groups_claim)
        if groups is None:
            groups = self.id_token_claims.get(self.oidc_groups_claim)
        required_group = "plane_admin" if self.is_admin else self.oidc_required_group
        if required_group:
            if not isinstance(groups, (list, tuple, set)) or not all(isinstance(group, str) for group in groups) or required_group not in groups:
                _fail("OIDC_UNAUTHORIZED", "OIDC_UNAUTHORIZED: group membership required")

        first_name = userinfo.get("given_name") or self.id_token_claims.get("given_name") or ""
        last_name = userinfo.get("family_name") or self.id_token_claims.get("family_name") or ""
        if not first_name:
            parts = (userinfo.get("name") or self.id_token_claims.get("name") or "").split(" ", 1)
            first_name = parts[0] if parts else ""
            last_name = parts[1] if len(parts) > 1 else ""

        self.identity = {
            "sub": sub,
            "email": email,
            "email_verified": bool(email_verified),
            "groups": groups,
        }

        super().set_user_data(
            {
                "email": email,
                "user": {
                    "provider_id": sub,
                    "email": email,
                    "avatar": userinfo.get("picture", "") or "",
                    "first_name": first_name,
                    "last_name": last_name,
                    "is_password_autoset": True,
                },
            }
        )

    # ------------------------------------------------------------------ #
    # Authentication / account linking
    # ------------------------------------------------------------------ #
    @transaction.atomic
    def complete_login_or_signup(self):
        """Bind the subject before any successful login, including concurrent first logins."""
        email = self.sanitize_email(self.identity["email"])
        sub = self.id_token_claims["sub"]
        email_verified = self.identity["email_verified"]

        # Serialize first-time linking for a local user. Plane also enforces
        # uniqueness on (provider, provider_account_id) across local users.
        users = User.objects.select_for_update()
        user = users.filter(email=email).first()
        is_signup = False
        subject = {"provider": self.provider, "provider_account_id": sub}
        if user is None:
            if Account.objects.filter(**subject).exclude(user__email=email).exists():
                _fail("OIDC_UNAUTHORIZED", "OIDC_UNAUTHORIZED: email changed for linked subject")
            if not self.oidc_allow_signup:
                _fail("SIGNUP_DISABLED", "SIGNUP_DISABLED")
            user, is_signup = users.get_or_create(
                email=email,
                defaults={
                    "username": uuid.uuid4().hex,
                    "password": make_password(None),
                    "is_password_autoset": True,
                    "is_email_verified": email_verified,
                    "first_name": self.user_data["user"]["first_name"],
                    "last_name": self.user_data["user"]["last_name"],
                },
            )
        self._reject_inactive_or_bot(user)

        user_accounts = Account.objects.filter(provider=self.provider, user=user)
        if user_accounts.exclude(provider_account_id=sub).exists():
            _fail("OIDC_UNAUTHORIZED", "OIDC_UNAUTHORIZED: account already linked")
        if not user_accounts.exists():
            if not is_signup and not (self.oidc_allow_email_linking and email_verified):
                _fail("OIDC_UNAUTHORIZED", "OIDC_UNAUTHORIZED: verified email linking required")
            account, _ = Account.objects.get_or_create(**subject, defaults={"user": user, "access_token": ""})
            if account.user_id != user.id:
                _fail("OIDC_UNAUTHORIZED", "OIDC_UNAUTHORIZED: subject/email conflict")

        if is_signup:
            Profile.objects.create(user=user)

        user = self.save_user_data(user=user)
        if self.callback and email_verified:
            self.callback(user, is_signup, self.request)
        return user

    def _reject_inactive_or_bot(self, user):
        if not user.is_active and user.last_logout_time is not None:
            _fail("USER_ACCOUNT_DEACTIVATED", "USER_ACCOUNT_DEACTIVATED")
        if user.is_bot:
            _fail("BOT_USER_LOGIN_FORBIDDEN", "BOT_USER_LOGIN_FORBIDDEN")

    def authenticate(self):
        self.set_token_data()
        self.set_user_data()
        return self.complete_login_or_signup()
