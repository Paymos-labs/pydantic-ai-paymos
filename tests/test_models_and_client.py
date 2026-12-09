"""Unit tests for Pydantic v2 models, product-fact validators, and AsyncPaymosClient."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from paymos_pydantic_ai import (
    CRYPTO_ASSETS,
    DEPOSIT_NETWORK_NAMES,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FIAT_CURRENCIES,
    GOLD_BACKED_ASSETS,
    STABLECOINS,
    WITHDRAWAL_NETWORK_NAMES,
    WITHDRAWAL_NETWORKS,
    AsyncPaymosClient,
    CancelInvoiceInput,
    CancelWithdrawalInput,
    CreateInvoiceInput,
    CreateRefundInput,
    CreateWithdrawalInput,
    GetInvoiceInput,
    GetWithdrawalInput,
    Invoice,
    PaymosApiError,
    PaymosConfigurationError,
    PaymosError,
    PaymosScopeError,
    normalize_deposit_network,
    normalize_withdrawal_network,
)


def test_canonical_asset_and_network_counts() -> None:
    assert STABLECOINS == ("USDT", "USDC", "USD1", "DAI")
    assert GOLD_BACKED_ASSETS == ("XAUT",)
    assert "XAUT" not in STABLECOINS
    assert len(CRYPTO_ASSETS) == 5
    assert len(FIAT_CURRENCIES) == 45
    assert len(DEPOSIT_NETWORKS) == 13
    assert len(DEPOSIT_NETWORK_NAMES) == 13
    assert len(WITHDRAWAL_NETWORKS) == 11
    assert len(WITHDRAWAL_NETWORK_NAMES) == 11
    assert DEPOSIT_ONLY_NETWORKS == ("NEAR", "SUI")
    assert set(DEPOSIT_NETWORKS) - set(WITHDRAWAL_NETWORKS) == {"NEAR", "SUI"}


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("TRON", "TRC20"),
        ("trc20", "TRC20"),
        ("ETH", "ERC20"),
        ("ERC20", "ERC20"),
        ("BSC", "BEP20"),
        ("BEP20", "BEP20"),
        ("AVALANCHE", "AVAX"),
        ("AVAX", "AVAX"),
        ("SOLANA", "SOL"),
        ("SOL", "SOL"),
        ("POLYGON", "POLYGON"),
        ("ARBITRUM", "ARBITRUM"),
        ("OPTIMISM", "OPTIMISM"),
        ("BASE", "BASE"),
        ("TON", "TON"),
        ("NEAR", "NEAR"),
        ("SUI", "SUI"),
        ("PLASMA", "PLASMA"),
    ],
)
def test_deposit_network_normalization(raw: str, expected: str) -> None:
    assert normalize_deposit_network(raw) == expected


@pytest.mark.parametrize("deposit_only", ["NEAR", "near", "SUI", "sui"])
def test_withdrawal_rejects_deposit_only_networks(deposit_only: str) -> None:
    with pytest.raises(ValueError, match="deposit-only"):
        normalize_withdrawal_network(deposit_only)

    with pytest.raises(ValidationError, match="deposit-only"):
        CreateWithdrawalInput(
            destination_address="0x1234567890abcdef1234567890abcdef12345678",
            network=deposit_only,
            currency="USDT",
            amount="25.00",
            external_order_id="wdr-order-1",
        )


def test_create_invoice_input_validation_rules() -> None:
    ok_crypto = CreateInvoiceInput(
        amount="100.25",
        currency="xaut",
        network="eth",
        external_order_id="order-xaut-1",
        project_id="prj_1",
    )
    assert ok_crypto.currency == "XAUT"
    assert ok_crypto.network == "ERC20"

    ok_fiat = CreateInvoiceInput(
        amount="49.00",
        currency="usd",
        external_order_id="order-usd-1",
        project_id="prj_1",
        products=[{"title": "Pro Plan", "quantity": 1, "unit_amount": "49.00"}],
    )
    assert ok_fiat.currency == "USD"
    assert ok_fiat.network is None

    # Fiat invoice must omit network
    with pytest.raises(ValidationError, match="fiat"):
        CreateInvoiceInput(
            amount="49.00",
            currency="USD",
            network="TRC20",
            external_order_id="order-fiat-net",
            project_id="prj_1",
        )

    # Reserved wgt_ prefix rejected
    with pytest.raises(ValidationError, match="wgt_"):
        CreateInvoiceInput(
            amount="10.00",
            currency="USDT",
            external_order_id="wgt_reserved",
            project_id="prj_1",
        )

    # Non-positive / malformed amounts rejected
    for bad_amount in ("0", "0.00", "-5.00", " 10.00", "10.00 ", "1e3", "abc"):
        with pytest.raises(ValidationError):
            CreateInvoiceInput(
                amount=bad_amount,
                currency="USDT",
                external_order_id="order-bad-amt",
                project_id="prj_1",
            )

    # Unknown currency rejected
    with pytest.raises(ValidationError):
        CreateInvoiceInput(
            amount="10.00",
            currency="BTC",
            external_order_id="order-btc",
            project_id="prj_1",
        )

    # Extra unknown field forbidden
    with pytest.raises(ValidationError):
        CreateInvoiceInput(
            amount="10.00",
            currency="USDT",
            external_order_id="order-extra",
            project_id="prj_1",
            unexpected="nope",  # type: ignore[call-arg]
        )


def test_cancel_reason_utf16_bounds() -> None:
    ok_invoice = CancelInvoiceInput(invoice_id="inv_1", reason="😀" * 250)
    assert len(ok_invoice.reason) == 250

    with pytest.raises(ValidationError, match="500 UTF-16"):
        CancelInvoiceInput(invoice_id="inv_1", reason="😀" * 251)

    with pytest.raises(ValidationError):
        CancelWithdrawalInput(withdrawal_id="wdr_1", reason="   ")

    with pytest.raises(ValidationError, match="500 UTF-16"):
        CancelWithdrawalInput(withdrawal_id="wdr_1", reason="😀" * 251)


async def test_client_enforces_key_prefixes_and_scope_isolation() -> None:
    # Secret passed as API key rejected
    with pytest.raises(PaymosConfigurationError):
        AsyncPaymosClient(api_key="sk_test_not_a_key", api_secret="sk_test_secret")
    with pytest.raises(PaymosConfigurationError):
        AsyncPaymosClient(api_key="whsec_not_a_key", api_secret="sk_test_secret")
    with pytest.raises(PaymosConfigurationError):
        AsyncPaymosClient(api_key="bad_prefix_123", api_secret="sk_test_secret")

    transport = httpx.MockTransport(lambda _req: httpx.Response(200, json={}))

    async with AsyncPaymosClient(
        api_key="pk_test_payment_1",
        api_secret="sk_test_secret_1",
        project_id="prj_1",
        transport=transport,
    ) as pay_client:
        assert pay_client.key_scope == "payment"
        assert pay_client.is_sandbox is True
        assert pay_client.is_closed is True
        assert pay_client._ensure_http().follow_redirects is False
        assert pay_client.is_closed is False
        assert "sk_test_secret_1" not in repr(pay_client)
        assert "pk_test_payment_1" not in repr(pay_client)

        with pytest.raises(PaymosScopeError):
            await pay_client.get_balances()
        with pytest.raises(PaymosScopeError):
            await pay_client.create_withdrawal(
                destination_address="TX1234567890",
                network="TRC20",
                currency="USDT",
                amount="10.00",
                external_order_id="wdr-1",
            )
        with pytest.raises(PaymosScopeError):
            await pay_client.get_withdrawal("wdr_1")
        with pytest.raises(PaymosScopeError):
            await pay_client.cancel_withdrawal("wdr_1", "Mistake")

    async with AsyncPaymosClient(
        api_key="rk_live_payout_1",
        api_secret="sk_live_secret_1",
        transport=transport,
    ) as payout_client:
        assert payout_client.key_scope == "payout"
        assert payout_client.is_sandbox is False
        with pytest.raises(PaymosScopeError):
            await payout_client.create_invoice(
                amount="10.00",
                currency="USDT",
                external_order_id="ord-1",
                project_id="prj_1",
            )
        with pytest.raises(PaymosScopeError):
            await payout_client.get_invoice("inv_1")
        with pytest.raises(PaymosScopeError):
            await payout_client.list_invoices()
        with pytest.raises(PaymosScopeError):
            await payout_client.cancel_invoice("inv_1", "Cancel")
        with pytest.raises(PaymosScopeError):
            await payout_client.create_refund(invoice_id="inv_1", mode="full", external_order_id="ref-1")
        with pytest.raises(PaymosScopeError):
            await payout_client.list_payment_channels()


async def test_client_does_not_follow_redirects_and_retries_idempotently() -> None:
    calls: list[tuple[str, str]] = []
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, str(request.url)))
        # Redirect must NOT be followed
        if request.url.path == "/v1/invoices/inv_redirect":
            return httpx.Response(302, headers={"Location": "https://evil.example/steal"})
        # GET 503 retries and succeeds on 2nd attempt
        if request.method == "GET" and request.url.path == "/v1/invoices/inv_retry":
            if len([c for c in calls if "inv_retry" in c[1]]) == 1:
                return httpx.Response(503, json={"title": "Service Unavailable", "status": 503, "code": "unavailable"})
            return httpx.Response(
                200,
                json={
                    "invoice_id": "inv_retry",
                    "project_id": "prj_1",
                    "status": "paid",
                    "is_final": True,
                    "is_test": True,
                    "payment_url": "https://pay.paymos.io/i/inv_retry",
                    "order": {"external_id": "ord-1", "amount": "10.00", "currency": "USDT"},
                    "created_at": 1700000000,
                    "updated_at": 1700000000,
                },
            )
        # POST 500 must NOT retry (non-idempotent on 5xx)
        if request.method == "POST" and request.url.path == "/v1/invoices":
            body = json.loads(request.content.decode("utf-8"))
            if body["external_order_id"] == "ord-500":
                return httpx.Response(500, json={"title": "Server Error", "status": 500, "code": "server_error"})
            # POST 429 DOES retry honoring Retry-After
            if body["external_order_id"] == "ord-429":
                attempts = len([c for c in calls if c[0] == "POST"])
                if attempts == 1:
                    return httpx.Response(
                        429,
                        headers={"Retry-After": "1"},
                        json={"title": "Too Many Requests", "status": 429, "code": "rate_limit"},
                    )
                return httpx.Response(
                    201,
                    json={
                        "invoice_id": "inv_429",
                        "project_id": "prj_1",
                        "status": "awaiting_client",
                        "is_final": False,
                        "is_test": True,
                        "payment_url": "https://pay.paymos.io/i/inv_429",
                        "order": {"external_id": "ord-429", "amount": "10.00", "currency": "USDT"},
                        "created_at": 1700000000,
                        "updated_at": 1700000000,
                    },
                )
        return httpx.Response(404, json={"title": "Not Found", "status": 404})

    transport = httpx.MockTransport(handler)
    async with AsyncPaymosClient(
        api_key="pk_test_retry_key",
        api_secret="sk_test_retry_secret",
        project_id="prj_1",
        max_retries=2,
        base_delay_seconds=0.01,
        transport=transport,
        clock=lambda: 1700000000.0,
        sleep=fake_sleep,
    ) as client:
        with pytest.raises(PaymosApiError) as redirect_exc:
            await client.get_invoice("inv_redirect")
        assert redirect_exc.value.status == 302

        inv = await client.get_invoice("inv_retry")
        assert inv.invoice_id == "inv_retry"
        assert len([c for c in calls if "inv_retry" in c[1]]) == 2

        calls.clear()
        with pytest.raises(PaymosApiError) as post_500:
            await client.create_invoice(amount="10.00", currency="USDT", external_order_id="ord-500")
        assert post_500.value.status == 500
        assert len(calls) == 1  # POST did NOT retry 500

        calls.clear()
        sleeps.clear()
        inv_429 = await client.create_invoice(amount="10.00", currency="USDT", external_order_id="ord-429")
        assert inv_429.invoice_id == "inv_429"
        assert len(calls) == 2
        assert sleeps == [1.0]


async def test_client_rejects_oversized_response_and_redacts_transport_errors() -> None:
    def oversized_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Length": str(11 * 1024 * 1024)}, content=b"{}")

    async with AsyncPaymosClient(
        api_key="pk_test_size_key",
        api_secret="sk_test_size_secret",
        transport=httpx.MockTransport(oversized_handler),
    ) as client:
        with pytest.raises(PaymosError, match="maximum allowed size"):
            await client.get_invoice("inv_1")

    def failing_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Connection failed with sk_test_secret_leak and pk_test_key_leak")

    async with AsyncPaymosClient(
        api_key="pk_test_key_leak",
        api_secret="sk_test_secret_leak",
        max_retries=0,
        transport=httpx.MockTransport(failing_handler),
    ) as client:
        with pytest.raises(PaymosError) as exc_info:
            await client.get_invoice("inv_1")
        assert "sk_test_secret_leak" not in str(exc_info.value)
        assert "pk_test_key_leak" not in str(exc_info.value)
        assert "[REDACTED]" in str(exc_info.value)


@pytest.mark.parametrize(
    "bad_id",
    [
        "%2e%2e",
        "inv_1%2f..%2fbalances",
        "inv_1%00",
        "inv_1..2",
        "inv_1 foo",
        " inv_1 ",
        "\u00a0inv_1",
        "inv_1;drop",
        "inv_caf\u00e9",
        ".",
        "..",
    ],
)
def test_path_id_models_reject_percent_traversal_whitespace_semicolon_and_non_ascii(bad_id: str) -> None:
    with pytest.raises(ValidationError):
        GetInvoiceInput(invoice_id=bad_id)
    with pytest.raises(ValidationError):
        CancelInvoiceInput(invoice_id=bad_id, reason="Valid reason")
    with pytest.raises(ValidationError):
        CreateRefundInput(invoice_id=bad_id, mode="full", external_order_id="ref-1")
    with pytest.raises(ValidationError):
        GetWithdrawalInput(withdrawal_id=bad_id)
    with pytest.raises(ValidationError):
        CancelWithdrawalInput(withdrawal_id=bad_id, reason="Valid reason")


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
async def test_client_rejects_non_standard_json_constants_in_api_response(constant: str) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=f'{{"amount": {constant}}}'.encode("utf-8"))

    async with AsyncPaymosClient(
        api_key="pk_test_json_const",
        api_secret="sk_test_json_const_secret",
        transport=httpx.MockTransport(handler),
    ) as client:
        with pytest.raises(PaymosError, match="invalid JSON"):
            await client.get_invoice("inv_1")


async def test_wire_model_accepts_null_transfers_and_wraps_malformed_200_safely() -> None:
    valid_null_transfers = {
        "invoice_id": "inv_null_tx",
        "project_id": "prj_1",
        "status": "awaiting_payment",
        "is_final": False,
        "is_test": True,
        "payment_url": "https://pay.paymos.io/i/inv_null_tx",
        "order": {"external_id": "ord-1", "amount": "10.00", "currency": "USDT"},
        "payment": {
            "currency": "USDT",
            "network": "TRC20",
            "expected": "10.00",
            "transfers": None,
        },
        "created_at": 1700000000,
        "updated_at": 1700000000,
    }
    parsed = Invoice.model_validate(valid_null_transfers)
    assert parsed.payment is not None
    assert parsed.payment.transfers == []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/invoices/inv_null_tx":
            return httpx.Response(200, json=valid_null_transfers)
        # Malformed 200 response containing raw sensitive text
        return httpx.Response(
            200,
            json={
                "invoice_id": 12345,
                "secret_echo": "sk_test_raw_dict_secret_999",
                "unexpected_blob": {"raw": "sensitive_internal_value"},
            },
        )

    async with AsyncPaymosClient(
        api_key="pk_test_wire",
        api_secret="sk_test_raw_dict_secret_999",
        transport=httpx.MockTransport(handler),
    ) as client:
        inv = await client.get_invoice("inv_null_tx")
        assert inv.payment is not None
        assert inv.payment.transfers == []

        with pytest.raises(PaymosError) as exc_info:
            await client.get_invoice("inv_bad_shape")
        assert type(exc_info.value) is PaymosError
        assert "unexpected response shape for get_invoice" in str(exc_info.value)
        assert "sk_test_raw_dict_secret_999" not in str(exc_info.value)
        assert "sensitive_internal_value" not in str(exc_info.value)
