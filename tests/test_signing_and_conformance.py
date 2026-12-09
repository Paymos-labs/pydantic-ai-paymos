"""Canonical Paymos signing, dual-v1 webhook conformance (all 20 vectors), SSRF, and redaction tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from paymos_pydantic_ai import (
    PaymosApiError,
    PaymosConfigurationError,
    PaymosError,
    PaymosWebhookVerificationError,
    SignatureMismatchError,
    TimestampSkewError,
    WebhookVerifier,
    build_signed_headers,
    build_webhook_signature_header,
    canonicalize_query,
    construct_webhook_event,
    is_valid_base_url,
    mask_api_key,
    normalize_base_url,
    parse_problem_details,
    parse_webhook_signature_header,
    redact_secrets,
    redact_value,
    sha256_hex,
    sign_request,
    sign_webhook_payload,
    utf16_len,
    validate_api_key,
    validate_api_secret,
    validate_header_value,
    validate_payment_url,
    validate_request_path,
    validate_user_agent,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
)

FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "contract.json"
CONTRACT: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
VECTORS: dict[str, Any] = CONTRACT["vectors"]
TON_VECTORS: list[dict[str, Any]] = VECTORS["ton_webhooks"]["vectors"]


def _walk_path(obj: dict[str, Any], path: list[str]) -> Any:
    current: Any = obj
    for segment in path:
        current = current[segment]
    return current


def test_monorepo_contract_fixture_in_sync() -> None:
    """Ensure bundled contract.json matches monorepo sdk-conformance/contract.json when present."""
    monorepo_contract = Path(__file__).resolve().parents[2] / "sdk-conformance" / "contract.json"
    if monorepo_contract.is_file():
        assert json.loads(monorepo_contract.read_text(encoding="utf-8")) == CONTRACT


def test_vector_01_post_signing() -> None:
    vec = VECTORS["post_signing"]
    assert sha256_hex(vec["body"]) == vec["body_sha256"]

    signed = sign_request(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=vec["query"],
        body=vec["body"],
    )
    assert signed.body_hash == "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53"
    assert signed.signature == "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert signed.authorization == "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert signed.headers["Authorization"] == vec["authorization"]
    assert signed.headers["X-Request-Timestamp"] == "1700000000"

    headers = build_signed_headers(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=vec["query"],
        body=vec["body"],
    )
    assert headers["Authorization"] == vec["authorization"]
    assert headers["X-Request-Timestamp"] == "1700000000"
    assert headers["Content-Type"] == "application/json"
    assert headers["User-Agent"] == "paymos-pydantic-ai/1.0.0"


def test_vector_02_post_empty_body_signing() -> None:
    vec = VECTORS["post_empty_body_signing"]
    assert sha256_hex("") == ""
    assert sha256_hex(b"") == ""
    assert sha256_hex(None) == ""

    signed = sign_request(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=vec["query"],
        body=vec["body"],
    )
    assert signed.body_hash == ""
    assert signed.signature == "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    assert signed.authorization == "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="

    headers = build_signed_headers(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=vec["query"],
        body="",
    )
    assert "Content-Type" not in headers


def test_vector_03_get_query_signing() -> None:
    vec = VECTORS["get_query_signing"]
    canonical_q = canonicalize_query(
        {
            "status": ["paid_over", "paid"],
            "project_id": "prj/a",
            "limit": 50,
        }
    )
    assert canonical_q == vec["query"]

    signed = sign_request(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=canonical_q,
        body=vec["body"],
    )
    assert signed.signature == "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="
    assert signed.signature == vec["signature"]


def test_vector_04_dual_v1_webhook_signature() -> None:
    vec = VECTORS["webhook"]
    assert vec["signature"] == "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    assert (
        sign_webhook_payload(vec["secret"], vec["timestamp"], vec["raw_body"])
        == "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    )

    verifier = WebhookVerifier(vec["secret"], tolerance_seconds=vec["tolerance_seconds"])
    assert vec["secret"] not in repr(verifier)
    assert vec["secret"] not in str(verifier)
    assert verifier.verify(vec["raw_body"], vec["header"], now_seconds=vec["now"]) is True

    result = verifier.verify_detailed(vec["raw_body"], vec["header"], now_seconds=vec["now"])
    assert result.valid is True
    assert result.matched_index == 1
    assert result.signature_count == 2
    assert result.skew_seconds == 0

    event = verifier.construct_event(vec["raw_body"].encode("utf-8"), vec["header"], now_seconds=vec["now"])
    assert event["event_id"] == "evt_123"
    assert event["event_type"] == "invoice.paid"
    assert event["data"]["invoice_id"] == "inv_123"


def test_total_canonical_vector_count_is_20() -> None:
    """Confirm 3 request-signing + 1 dual-v1 webhook + 16 TON webhook vectors = 20 total."""
    assert len(TON_VECTORS) == 16
    assert 3 + 1 + len(TON_VECTORS) == 20


@pytest.mark.parametrize("vector", TON_VECTORS, ids=[v["name"] for v in TON_VECTORS])
def test_vectors_05_to_20_ton_webhooks(vector: dict[str, Any]) -> None:
    secret = VECTORS["ton_webhooks"]["secret"]
    now = VECTORS["ton_webhooks"]["now"]
    verifier = WebhookVerifier(secret, tolerance_seconds=300)

    assert verifier.verify(vector["raw_body"], vector["header"], now_seconds=now)
    event = verifier.construct_event(vector["raw_body"].encode("utf-8"), vector["header"], now_seconds=now)
    assert event["event_id"] == vector["event_id"]
    assert event["event_type"] == vector["event_type"]
    assert event["version"] == vector["version"]
    for expectation in vector["expect"]:
        assert _walk_path(event["data"], expectation["path"]) == expectation["value"]


def test_webhook_replay_window_and_tamper_rejection() -> None:
    vec = VECTORS["webhook"]
    ts = vec["timestamp"]
    verifier = WebhookVerifier(vec["secret"], tolerance_seconds=300)

    assert verifier.verify(vec["raw_body"], vec["header"], now_seconds=ts + 300)
    assert verifier.verify(vec["raw_body"], vec["header"], now_seconds=ts - 300)
    assert not verifier.verify(vec["raw_body"], vec["header"], now_seconds=ts + 301)
    assert not verifier.verify(vec["raw_body"], vec["header"], now_seconds=ts - 301)

    with pytest.raises(TimestampSkewError):
        verifier.construct_event(vec["raw_body"], vec["header"], now_seconds=ts + 301)

    tampered = vec["raw_body"].replace("inv_123", "inv_999")
    with pytest.raises(SignatureMismatchError):
        verifier.construct_event(tampered, vec["header"], now_seconds=ts)

    with pytest.raises(SignatureMismatchError):
        construct_webhook_event(vec["raw_body"], vec["header"], "whsec_wrong", now_seconds=ts)

    assert not verify_webhook_signature(vec["raw_body"], vec["header"], vec["secret"], tolerance_seconds=-1, now_seconds=ts)
    with pytest.raises(PaymosWebhookVerificationError):
        construct_webhook_event(vec["raw_body"], vec["header"], vec["secret"], tolerance_seconds=-1, now_seconds=ts)


@pytest.mark.parametrize(
    "bad_header",
    [
        "",
        "   ",
        f"t=1700000000,t=1700000000,v1={VECTORS['webhook']['signature']}",
        f"t=0,v1={VECTORS['webhook']['signature']}",
        f"t=01700000000,v1={VECTORS['webhook']['signature']}",
        "t=1700000000",
        f"v1={VECTORS['webhook']['signature']}",
        "t=1700000000,v1=not-64-hex",
        f"t=1700000000,v1={VECTORS['webhook']['signature']},",
        f"t=1700000000,v1={VECTORS['webhook']['signature']}\r\n",
        f"\ufefft=1700000000,v1={VECTORS['webhook']['signature']}",
        f"t= 1700000000 ,v1={VECTORS['webhook']['signature']}",
        f"t =1700000000,v1={VECTORS['webhook']['signature']}",
        f"t=1700000000,v1= {VECTORS['webhook']['signature']}",
        f"t=1700000000,v1 ={VECTORS['webhook']['signature']}",
    ],
)
def test_webhook_rejects_malformed_headers(bad_header: str) -> None:
    vec = VECTORS["webhook"]
    assert parse_webhook_signature_header(bad_header) is None
    assert not verify_webhook_signature(vec["raw_body"], bad_header, vec["secret"], now_seconds=vec["now"])


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_webhook_rejects_non_standard_json_constants(constant: str) -> None:
    raw = (
        f'{{"event_id":"evt_nan","event_type":"invoice.paid","version":1,'
        f'"occurred_at":1700000000,"data":{{"val":{constant}}}}}'
    ).encode("utf-8")
    header = build_webhook_signature_header("whsec_test_secret", 1700000000, raw)
    verifier = WebhookVerifier("whsec_test_secret", tolerance_seconds=300)
    with pytest.raises(PaymosWebhookVerificationError, match="not valid UTF-8 JSON"):
        verifier.construct_event(raw, header, now_seconds=1700000000)


def test_canonicalize_query_sorts_percent_encoded_pairs() -> None:
    # RFC 3986 percent-encoding turns '/' into '%2F'; '%' (0x25) sorts before '-' (0x2D).
    assert canonicalize_query({"status": ["a-b", "a/b"]}) == "?status=a%2Fb&status=a-b"
    assert canonicalize_query({"k-1": "1", "k/1": "2"}) == "?k%2F1=2&k-1=1"
    assert canonicalize_query("?status=a-b&status=a%2Fb") == "?status=a%2Fb&status=a-b"
    assert canonicalize_query("?k-1=1&k%2F1=2") == "?k%2F1=2&k-1=1"


def test_webhook_dual_v1_rotation_helper_and_utf8_bytes() -> None:
    raw = '{"event_id":"evt_utf8","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"note":"café €"}}'.encode(
        "utf-8"
    )
    header = build_webhook_signature_header(
        "whsec_old_key",
        1700000000,
        raw,
        secondary_secret="whsec_new_key",
    )
    assert WebhookVerifier("whsec_old_key").verify(raw, header, now_seconds=1700000000)
    assert WebhookVerifier("whsec_new_key").verify(raw, header, now_seconds=1700000000)
    assert not WebhookVerifier("whsec_other").verify(raw, header, now_seconds=1700000000)


def test_problem_details_vectors_and_secret_redaction() -> None:
    flat_raw = json.dumps(VECTORS["problem_details"]["flat"])
    flat = parse_problem_details(flat_raw, status=409)
    assert flat is not None
    assert flat["code"] == "conflict"
    assert flat["field"] == "client_request_id"

    multi_raw = json.dumps(VECTORS["problem_details"]["multi"])
    multi = parse_problem_details(multi_raw, status=400)
    assert multi is not None
    assert multi["code"] == "validation_failed"
    assert multi["errors"][0]["field"] == "address"

    leaked_body = json.dumps(
        {
            "type": "about:blank",
            "title": "Unauthorized",
            "status": 401,
            "detail": "Rejected HMAC-SHA256 pk_test_123:sig== using sk_test_supersecret and whsec_hooksecret",
            "code": "unauthorized",
        }
    )
    err = PaymosApiError(401, leaked_body, secrets=("sk_test_supersecret", "pk_test_123"))
    for text in (str(err), err.raw_body, err.detail or "", json.dumps(err.to_safe_dict())):
        assert "sk_test_supersecret" not in text
        assert "whsec_hooksecret" not in text
        assert "pk_test_123" not in text
        assert "[REDACTED]" in text


def test_redact_secrets_and_mask_api_key() -> None:
    raw = (
        "Failed with sk_live_abc123 rk_live_xyz789 whsec_999 "
        "HMAC-SHA256 pk_live_1:AbCdEf== Bearer tok_123 custom_secret_value"
    )
    cleaned = redact_secrets(raw, secrets=("custom_secret_value",))
    for secret in ("sk_live_abc123", "rk_live_xyz789", "whsec_999", "AbCdEf==", "tok_123", "custom_secret_value"):
        assert secret not in cleaned

    nested = redact_value({"msg": "leak sk_test_hidden", "items": ["whsec_123"]}, secrets=("sk_test_hidden",))
    assert "sk_test_hidden" not in nested["msg"]
    assert "whsec_123" not in nested["items"][0]

    assert mask_api_key("pk_live_123456") == "pk_live_***"
    assert mask_api_key("rk_test_123456") == "rk_test_***"
    assert mask_api_key("unknown_key") == "[REDACTED]"


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://api.paymos.io",
        "https://localhost",
        "https://127.0.0.1",
        "https://169.254.169.254",
        "https://10.0.0.1",
        "https://192.168.1.1",
        "https://172.16.0.1",
        "https://[::1]",
        "https://[fe80::1]",
        "https://metadata.google.internal",
        "https://api.paymos.internal",
        "https://user:pass@api.paymos.io",
        "https://api.paymos.io/v1",
        "https://api.paymos.io?x=1",
        "https://api.paymos.io#frag",
        "https://api.paymos.io\r\n",
    ],
)
def test_strict_https_ssrf_guards(bad_url: str) -> None:
    assert is_valid_base_url(bad_url) is False
    with pytest.raises(PaymosConfigurationError):
        normalize_base_url(bad_url)


def test_valid_base_url_and_payment_url_guards() -> None:
    assert normalize_base_url("https://api.paymos.io/") == "https://api.paymos.io"
    assert normalize_base_url("https://api.paymos.io:443") == "https://api.paymos.io"
    assert validate_payment_url("https://pay.paymos.io/i/inv_123") == "https://pay.paymos.io/i/inv_123"
    with pytest.raises(PaymosError):
        validate_payment_url("http://pay.paymos.io/i/inv_123")
    with pytest.raises(PaymosError):
        validate_payment_url("https://169.254.169.254/latest/meta-data")


@pytest.mark.parametrize(
    "bad_path",
    [
        "v1/invoices",
        "//evil.example/v1/invoices",
        "/v1/invoices/../balances",
        "/v1/invoices/%2e%2e/balances",
        "/v1/invoices/inv_1%2f..%2fbalances",
        "/v1/invoices/inv_1\\cancel",
        "/v1/invoices?limit=10",
        "/v1/invoices#frag",
        "/v1/invoices\r\nX-Injected: 1",
        "/v1/invoices/%ZZ",
    ],
)
def test_path_traversal_and_header_injection_guards(bad_path: str) -> None:
    with pytest.raises(ValueError):
        validate_request_path(bad_path)

    with pytest.raises(ValueError):
        validate_user_agent("paymos-pydantic-ai/1.0.0\r\nX-Evil: true")
    with pytest.raises(ValueError):
        validate_header_value("bad\x00value")
    with pytest.raises(ValueError):
        validate_api_key("pk_test_bad:colon")
    with pytest.raises(ValueError):
        validate_api_key("pk_test_with space")
    with pytest.raises(ValueError):
        validate_api_secret("sk_test_bad\nline")


def test_utf16_len_counts_surrogate_pairs() -> None:
    assert utf16_len("abc") == 3
    assert utf16_len("😀") == 2
    assert utf16_len("😀" * 250) == 500
    assert utf16_len("😀" * 251) == 502
