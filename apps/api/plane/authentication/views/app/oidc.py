# Copyright (c) 2023-present Plane Software, Inc. and contributors
# SPDX-License-Identifier: AGPL-3.0-only
# See the LICENSE file for details.
#
# OIDC/SSO support for Plane Community Edition. See plane/SECURITY.md.
# This file is applied by plane/build/apply_patch.py against the pinned
# release; it is not part of upstream Plane.

# Python imports
import secrets
import time
from urllib.parse import urlencode, urljoin

# Django imports
from django.http import HttpResponseRedirect
from django.views import View

# Module imports
from plane.authentication.adapter.error import (
    AUTHENTICATION_ERROR_CODES,
    AuthenticationException,
)
from plane.authentication.provider.oauth.oidc import OIDCOAuthProvider
from plane.authentication.utils.host import base_host
from plane.authentication.utils.login import user_login
from plane.authentication.utils.oauth_state import validate_oauth_state
from plane.authentication.utils.redirection_path import get_redirection_path
from plane.authentication.utils.user_auth_workflow import post_user_auth_workflow
from plane.license.models import Instance
from plane.utils.path_validator import validate_next_path

# Secrets for one login attempt live in the session and are consumed exactly
# once. The state itself is validated (constant-time, single-use) by the shared
# upstream helper validate_oauth_state().
_SESSION_KEYS = ("oidc_nonce", "oidc_code_verifier", "oidc_ts")
_MAX_LOGIN_AGE = 600


def _clear_oidc_session(request):
    for key in _SESSION_KEYS:
        request.session.pop(key, None)


def _error_redirect(request, host, code, next_path=None):
    exc = AuthenticationException(
        error_code=AUTHENTICATION_ERROR_CODES[code],
        error_message=code,
    )
    params = exc.get_error_dict()
    if next_path:
        params["next_path"] = str(validate_next_path(next_path))
    return HttpResponseRedirect(urljoin(host, "?" + urlencode(params)))


class OIDCOauthInitiateEndpoint(View):
    def get(self, request):
        request.session["host"] = base_host(request=request, is_app=True)
        next_path = request.GET.get("next_path")
        if next_path:
            request.session["next_path"] = str(validate_next_path(next_path))

        instance = Instance.objects.first()
        if instance is None or not instance.is_setup_done:
            return _error_redirect(
                request,
                base_host(request=request, is_app=True),
                "INSTANCE_NOT_CONFIGURED",
                next_path,
            )

        try:
            state = secrets.token_urlsafe(32)
            nonce = secrets.token_urlsafe(32)
            code_verifier = secrets.token_urlsafe(64)
            provider = OIDCOAuthProvider(
                request=request,
                state=state,
                nonce=nonce,
                code_verifier=code_verifier,
            )
            request.session["state"] = state
            request.session["oidc_nonce"] = nonce
            request.session["oidc_code_verifier"] = code_verifier
            request.session["oidc_ts"] = int(time.time())
            return HttpResponseRedirect(provider.get_auth_url())
        except AuthenticationException as exc:
            params = exc.get_error_dict()
            if next_path:
                params["next_path"] = str(validate_next_path(next_path))
            url = urljoin(base_host(request=request, is_app=True), "?" + urlencode(params))
            return HttpResponseRedirect(url)


class OIDCCallbackEndpoint(View):
    def get(self, request):
        code = request.GET.get("code")
        state = request.GET.get("state")
        host = request.session.get("host") or base_host(request=request, is_app=True)
        next_path = request.session.get("next_path")

        # Single-use, constant-time state validation (upstream helper).
        if not validate_oauth_state(request=request, state=state):
            _clear_oidc_session(request)
            return _error_redirect(request, host, "OIDC_OAUTH_PROVIDER_ERROR", next_path)

        issued_at = int(request.session.get("oidc_ts") or 0)
        nonce = request.session.get("oidc_nonce")
        code_verifier = request.session.get("oidc_code_verifier")
        _clear_oidc_session(request)

        if not issued_at or (int(time.time()) - issued_at) > _MAX_LOGIN_AGE:
            return _error_redirect(request, host, "OIDC_OAUTH_PROVIDER_ERROR", next_path)
        if not nonce or not code_verifier or not code:
            return _error_redirect(request, host, "OIDC_OAUTH_PROVIDER_ERROR", next_path)

        try:
            provider = OIDCOAuthProvider(
                request=request,
                code=code,
                nonce=nonce,
                code_verifier=code_verifier,
                callback=post_user_auth_workflow,
            )
            user = provider.authenticate()
            user_login(request=request, user=user, is_app=True)
            path = (
                str(validate_next_path(next_path))
                if next_path
                else get_redirection_path(user=user)
            )
            return HttpResponseRedirect(urljoin(host, path))
        except AuthenticationException as exc:
            params = exc.get_error_dict()
            if next_path:
                params["next_path"] = str(validate_next_path(next_path))
            url = urljoin(host, "?" + urlencode(params))
            return HttpResponseRedirect(url)


class OIDCAdminInitiateEndpoint(View):
    """Use the instances path so upstream selects the separate admin cookie."""

    def get(self, request):
        host = base_host(request=request, is_admin=True)
        instance = Instance.objects.first()
        if instance is None or not instance.is_setup_done:
            return _error_redirect(request, host, "INSTANCE_NOT_CONFIGURED")
        try:
            state = secrets.token_urlsafe(32)
            nonce = secrets.token_urlsafe(32)
            verifier = secrets.token_urlsafe(64)
            provider = OIDCOAuthProvider(request=request, state=state, nonce=nonce,
                                         code_verifier=verifier, is_admin=True)
            request.session["state"] = state
            request.session["oidc_nonce"] = nonce
            request.session["oidc_code_verifier"] = verifier
            request.session["oidc_ts"] = int(time.time())
            return HttpResponseRedirect(provider.get_auth_url())
        except AuthenticationException as exc:
            return HttpResponseRedirect(urljoin(host, "?" + urlencode(exc.get_error_dict())))


class OIDCAdminCallbackEndpoint(View):
    def get(self, request):
        host = base_host(request=request, is_admin=True)
        state = request.GET.get("state")
        if not validate_oauth_state(request=request, state=state):
            _clear_oidc_session(request)
            return _error_redirect(request, host, "OIDC_OAUTH_PROVIDER_ERROR")
        issued_at = request.session.get("oidc_ts")
        nonce = request.session.get("oidc_nonce")
        verifier = request.session.get("oidc_code_verifier")
        _clear_oidc_session(request)
        now = int(time.time())
        if (not isinstance(issued_at, int) or not 0 <= now - issued_at <= _MAX_LOGIN_AGE
                or not nonce or not verifier or not request.GET.get("code")):
            return _error_redirect(request, host, "OIDC_OAUTH_PROVIDER_ERROR")
        try:
            provider = OIDCOAuthProvider(request=request, code=request.GET["code"],
                                         nonce=nonce, code_verifier=verifier, is_admin=True)
            user = provider.authenticate()
            user_login(request=request, user=user, is_admin=True)
            # This grant is session-bound and absolute; activity cannot renew it.
            request.session["oidc_admin_grant"] = {"user_id": str(user.pk), "expires": int(time.time()) + 300}
            return HttpResponseRedirect(urljoin(host, "general/"))
        except AuthenticationException as exc:
            return HttpResponseRedirect(urljoin(host, "?" + urlencode(exc.get_error_dict())))
