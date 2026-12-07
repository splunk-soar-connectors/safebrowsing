# Copyright (c) 2016-2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under
# the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
# either express or implied. See the License for the specific language governing permissions
# and limitations under the License.

import os
import re
import ssl
from pathlib import Path
from typing import Any

import httpx
from soar_sdk.action_results import ActionResult
from soar_sdk.exceptions import ActionFailure
from soar_sdk.logging import getLogger
from soar_sdk.params import Params

from .asset import Asset
from .safebrowsing_consts import (
    SAFEBROWSING_API_KEY_HEADER,
    SAFEBROWSING_BASE_URL,
    SAFEBROWSING_CLIENT_ID,
    SAFEBROWSING_CLIENT_VERSION,
    SAFEBROWSING_DEFAULT_TIMEOUT,
    SAFEBROWSING_EMPTY_PARAM,
    SAFEBROWSING_ERROR_CA_BUNDLE,
    SAFEBROWSING_ERROR_FROM_SERVER,
    SAFEBROWSING_ERROR_HTTP_STATUS,
    SAFEBROWSING_ERROR_REQUEST_TIMEOUT,
    SAFEBROWSING_ERROR_SERVER_CONNECTION,
    SAFEBROWSING_PLATFORM_TYPES,
    SAFEBROWSING_THREAT_ENTRY_TYPES,
    SAFEBROWSING_THREAT_MATCHES_ENDPOINT,
    SAFEBROWSING_THREAT_TYPES,
)

logger = getLogger()

DEFANGED_SCHEME = re.compile(r"^(hxxps?|https?)(?::|\[:\])//", re.IGNORECASE)
DEFANGED_DOT = re.compile(r"\[(?:\.|dot)\]|\((?:\.|dot)\)|\{\.\}", re.IGNORECASE)


def build_url(endpoint: str) -> str:
    return f"{SAFEBROWSING_BASE_URL}/{endpoint.lstrip('/')}"


def auth_headers(asset: Asset) -> dict[str, str]:
    """The API key always travels in a header, never in the URL (PAPP-38040)."""
    return {SAFEBROWSING_API_KEY_HEADER: asset.key}


def connection_error_message(error: Exception) -> str:
    """Only the exception type is reported, so credentials can never leak."""
    return f"{SAFEBROWSING_ERROR_SERVER_CONNECTION}: {type(error).__name__}"


def get_tls_verification(verify_ssl: bool = True) -> bool | ssl.SSLContext:
    """Honor the Requests CA bundle settings the legacy app relied on.

    HTTPX ignores REQUESTS_CA_BUNDLE and CURL_CA_BUNDLE, so deployments that trust
    a proxy CA through them would otherwise fail TLS verification after upgrading.
    """
    if not verify_ssl:
        return False
    ca_bundle = os.environ.get("REQUESTS_CA_BUNDLE") or os.environ.get("CURL_CA_BUNDLE")
    if not ca_bundle:
        return True
    try:
        if Path(ca_bundle).is_dir():
            return ssl.create_default_context(capath=ca_bundle)
        return ssl.create_default_context(cafile=ca_bundle)
    except OSError as error:
        raise ActionFailure(SAFEBROWSING_ERROR_CA_BUNDLE) from error


def timeout_error_message(seconds: float) -> str:
    return SAFEBROWSING_ERROR_REQUEST_TIMEOUT.format(seconds=f"{seconds:g}")


def _server_error_message(status_code: int, resp_json: Any) -> str:
    """Report the HTTP status, plus Google's error status and message when sent."""
    message = SAFEBROWSING_ERROR_HTTP_STATUS.format(status=status_code)
    if not (isinstance(resp_json, dict) and isinstance(resp_json.get("error"), dict)):
        return message
    error = resp_json["error"]

    google_status = error.get("status")
    if isinstance(google_status, str) and google_status.strip():
        message += f" ({google_status.strip()})"

    google_message = error.get("message")
    if isinstance(google_message, str) and google_message.strip():
        message += f": {google_message.strip()}"
    return message


def make_rest_call(
    asset: Asset, endpoint: str, method: str = "GET", body: dict | None = None
) -> dict:
    try:
        with httpx.Client(
            verify=get_tls_verification(), timeout=SAFEBROWSING_DEFAULT_TIMEOUT
        ) as client:
            response = client.request(
                method, build_url(endpoint), headers=auth_headers(asset), json=body
            )
    except httpx.TimeoutException:
        raise ActionFailure(
            timeout_error_message(SAFEBROWSING_DEFAULT_TIMEOUT)
        ) from None
    except httpx.HTTPError as error:
        logger.debug(f"Safe Browsing request failed: {type(error).__name__}")
        raise ActionFailure(connection_error_message(error)) from None

    try:
        resp_json = response.json()
    except ValueError:
        resp_json = None

    if response.status_code != httpx.codes.OK:
        raise ActionFailure(_server_error_message(response.status_code, resp_json))
    if not isinstance(resp_json, dict):
        raise ActionFailure(SAFEBROWSING_ERROR_FROM_SERVER)
    return resp_json


def require_value(value: str, name: str) -> str:
    """Return the value without surrounding spaces; fail if nothing is left."""
    value = value.strip()
    if not value:
        raise ActionFailure(SAFEBROWSING_EMPTY_PARAM.format(name=name))
    return value


def failed_result(
    error: ActionFailure, action_name: str, params: Params
) -> ActionResult:
    """Build a failed result with the submitted value in param."""
    error.set_action_name(action_name)
    return ActionResult(False, str(error), param=params.model_dump())


def normalize_indicator(value: str) -> str:
    """Turn a defanged URL or domain (hxxp://example[.]com) back to its normal form."""
    value = DEFANGED_SCHEME.sub(
        lambda match: match.group(1).lower().replace("xx", "tt") + "://", value
    )
    return DEFANGED_DOT.sub(".", value)


def lookup_threat_matches(asset: Asset, value: str) -> dict:
    """Ask Google Safe Browsing for threat matches on a URL or domain."""
    normalized = normalize_indicator(value)
    if normalized != value:
        logger.progress("Input was normalized before the lookup")
    body = {
        "client": {
            "clientId": SAFEBROWSING_CLIENT_ID,
            "clientVersion": SAFEBROWSING_CLIENT_VERSION,
        },
        "threatInfo": {
            "threatTypes": SAFEBROWSING_THREAT_TYPES,
            "platformTypes": SAFEBROWSING_PLATFORM_TYPES,
            "threatEntryTypes": SAFEBROWSING_THREAT_ENTRY_TYPES,
            "threatEntries": [{"url": normalized}],
        },
    }
    return make_rest_call(
        asset, SAFEBROWSING_THREAT_MATCHES_ENDPOINT, method="POST", body=body
    )
