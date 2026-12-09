"""Async SSRF-hardened httpx client for the Paymos Merchant API (/v1/*)."""

from __future__ import annotations

import asyncio
import json
import math
import re
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Any, Literal, TypeVar
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ValidationError

from .constants import (
    DEFAULT_BASE_DELAY_SECONDS,
    DEFAULT_BASE_URL,
    DEFAULT_MAX_RETRIES,
    DEFAULT_TIMEOUT_SECONDS,
    MAX_RESPONSE_BYTES,
    MAX_RETRY_DELAY_SECONDS,
    REDACTED,
    TIMESTAMP_HEADER,
    USER_AGENT,
)
from .models import (
    Balance,
    CancelInvoiceInput,
    CancelWithdrawalInput,
    CreateInvoiceInput,
    CreateRefundInput,
    CreateWithdrawalInput,
    GetInvoiceInput,
    GetWithdrawalInput,
    Invoice,
    InvoicePage,
    InvoiceProductInput,
    ListInvoicesInput,
    ListPaymentChannelsInput,
    PaymentChannelPage,
    Refund,
    Withdrawal,
)
from .signing import (
    PaymosApiError,
    PaymosConfigurationError,
    PaymosError,
    PaymosScopeError,
    canonicalize_query,
    encode_path_segment,
    mask_api_key,
    normalize_base_url,
    parse_retry_after_seconds,
    redact_secrets,
    sign_request,
    validate_api_key,
    validate_api_secret,
    validate_payment_url,
    validate_request_path,
    validate_user_agent,
)

KeyScope = Literal["payment", "payout"]
_ModelT = TypeVar("_ModelT", bound=BaseModel)

_ASCII_METHOD_RE = re.compile(r"^[A-Za-z]+$", re.ASCII)
_CONTROL_OR_C1_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant is not allowed: {token!r}")


def detect_key_scope(api_key: str) -> KeyScope:
    """Infer the Paymos API key scope from its canonical prefix.

    - ``pk_live_*`` / ``pk_test_*`` -> ``"payment"`` (invoices, refunds, payment channels)
    - ``rk_live_*`` / ``rk_test_*`` -> ``"payout"`` (balances, withdrawals)
    """
    if api_key.startswith(("pk_live_", "pk_test_")):
        return "payment"
    if api_key.startswith(("rk_live_", "rk_test_")):
        return "payout"
    if api_key.startswith(("sk_", "whsec_")):
        raise PaymosConfigurationError(
            "Received a secret token where a Paymos API key ID (pk_live_*, pk_test_*, rk_live_*, or rk_test_*) was expected."
        )
    raise PaymosConfigurationError(
        "Unrecognized Paymos API key prefix: expected pk_live_*, pk_test_* (Payment key) "
        "or rk_live_*, rk_test_* (Payout key)."
    )


def _is_idempotent_method(method: str) -> bool:
    return method in {"GET", "HEAD", "OPTIONS"}


def _is_retryable_429_method(method: str) -> bool:
    return method in {"GET", "HEAD", "OPTIONS", "POST"}


class _NonClosingAsyncTransport(httpx.AsyncBaseTransport):
    """Proxy wrapping a caller-owned ``httpx.AsyncBaseTransport`` so ``aclose()`` never closes it."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self._inner = inner

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        return None


class AsyncPaymosClient:
    """Async canonical HMAC-SHA256 client for the Paymos Merchant API (``https://api.paymos.io``).

    Enforces:
    - Single public HTTPS origin (``https://api.paymos.io`` for both Sandbox ``*_test_*`` and Production ``*_live_*``)
    - ``follow_redirects=False`` and ``verify=True`` on the underlying ``httpx.AsyncClient``
    - Strict ``pk_*`` (Payment) vs ``rk_*`` (Payout) key scope isolation
    - Idempotent-only retries on transport/5xx errors (``GET``/``HEAD``/``OPTIONS``) and 429 retries with ``Retry-After``
    - Bounded response body reads and secret redaction across every error path
    """

    def __init__(
        self,
        api_key: str,
        api_secret: str,
        *,
        project_id: str | None = None,
        base_url: str = DEFAULT_BASE_URL,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_delay_seconds: float = DEFAULT_BASE_DELAY_SECONDS,
        user_agent: str = USER_AGENT,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] | None = None,
        sleep: Callable[[float], Awaitable[None]] | None = None,
    ) -> None:
        try:
            self._api_key = validate_api_key(api_key)
            self._api_secret = validate_api_secret(api_secret)
            self._user_agent = validate_user_agent(user_agent)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc

        self.key_scope: KeyScope = detect_key_scope(self._api_key)
        self.base_url = normalize_base_url(base_url)

        if project_id is None:
            self.project_id: str | None = None
        else:
            if not isinstance(project_id, str) or not project_id.strip() or _CONTROL_OR_C1_RE.search(project_id):
                raise PaymosConfigurationError("project_id must be a non-empty string without control characters.")
            self.project_id = project_id.strip()

        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise PaymosConfigurationError("timeout_seconds must be a positive finite number.")
        if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries < 0:
            raise PaymosConfigurationError("max_retries must be a non-negative integer.")
        if (
            isinstance(base_delay_seconds, bool)
            or not isinstance(base_delay_seconds, (int, float))
            or not math.isfinite(base_delay_seconds)
            or base_delay_seconds < 0
        ):
            raise PaymosConfigurationError("base_delay_seconds must be a non-negative finite number.")

        self.timeout_seconds = float(timeout_seconds)
        self.max_retries = max_retries
        self.base_delay_seconds = float(base_delay_seconds)
        self._clock: Callable[[], float] = clock if clock is not None else time.time
        self._sleep: Callable[[float], Awaitable[None]] = sleep if sleep is not None else asyncio.sleep
        self._base_origin = urlsplit(self.base_url)
        self._transport: _NonClosingAsyncTransport | None = (
            _NonClosingAsyncTransport(transport) if transport is not None else None
        )
        self._http: httpx.AsyncClient | None = None

    def _ensure_http(self) -> httpx.AsyncClient:
        """Lazily create or recreate the underlying ``httpx.AsyncClient`` when needed."""
        if self._http is None or self._http.is_closed:
            self._http = httpx.AsyncClient(
                timeout=self.timeout_seconds,
                follow_redirects=False,
                verify=True,
                transport=self._transport,
            )
        return self._http

    @property
    def is_closed(self) -> bool:
        """Return ``True`` when no active ``httpx.AsyncClient`` connection pool is open."""
        return self._http is None or self._http.is_closed

    @property
    def is_sandbox(self) -> bool:
        """Return ``True`` when using a Sandbox credential (``pk_test_*`` or ``rk_test_*``)."""
        return self._api_key.startswith(("pk_test_", "rk_test_"))

    def __repr__(self) -> str:
        return (
            f"AsyncPaymosClient("
            f"base_url={self.base_url!r}, "
            f"key_scope={self.key_scope!r}, "
            f"project_id={self.project_id!r}, "
            f"api_key={mask_api_key(self._api_key)!r}, "
            f"api_secret={REDACTED!r})"
        )

    def __str__(self) -> str:
        return self.__repr__()

    async def __aenter__(self) -> AsyncPaymosClient:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close the underlying ``httpx.AsyncClient`` connection pool if open."""
        if self._http is not None and not self._http.is_closed:
            await self._http.aclose()

    def _validate_response(self, model_cls: type[_ModelT], raw: Any, operation: str) -> _ModelT:
        """Validate an API response payload without leaking raw response fields or misclassifying as user input error."""
        try:
            return model_cls.model_validate(raw)
        except ValidationError:
            raise PaymosError(
                f"Paymos API returned an unexpected response shape for {operation}."
            ) from None

    def _secrets(self) -> tuple[str, ...]:
        return (self._api_secret, self._api_key)

    def _require_scope(self, required: KeyScope, operation: str) -> None:
        if self.key_scope != required:
            if required == "payment":
                raise PaymosScopeError(
                    f"Operation '{operation}' requires a Paymos Payment API key (pk_live_* or pk_test_*), "
                    f"not a Payout key ({mask_api_key(self._api_key)})."
                )
            raise PaymosScopeError(
                f"Operation '{operation}' requires a Paymos Payout API key (rk_live_* or rk_test_*), "
                f"not a Payment key ({mask_api_key(self._api_key)})."
            )

    async def _read_bounded_response(self, response: httpx.Response) -> bytes:
        raw_cl = response.headers.get("content-length")
        if raw_cl is not None:
            try:
                declared = int(raw_cl.strip())
            except ValueError:
                declared = None
            if declared is not None and declared > MAX_RESPONSE_BYTES:
                raise PaymosError(
                    f"Paymos API response exceeded maximum allowed size of {MAX_RESPONSE_BYTES} bytes."
                )

        buf = bytearray()
        async for chunk in response.aiter_bytes(chunk_size=16_384):
            if not chunk:
                continue
            buf.extend(chunk)
            if len(buf) > MAX_RESPONSE_BYTES:
                raise PaymosError(
                    f"Paymos API response exceeded maximum allowed size of {MAX_RESPONSE_BYTES} bytes."
                )
        return bytes(buf)

    async def request(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, Any] | str | None = None,
        payload: Mapping[str, Any] | None = None,
        max_retries: int | None = None,
    ) -> Any:
        """Execute a canonically signed Paymos Merchant API request."""
        if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
            raise PaymosConfigurationError("HTTP method must be a non-empty ASCII alphabetic token.")
        upper_method = method.upper()

        try:
            clean_path = validate_request_path(path)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc

        try:
            query_str = canonicalize_query(query)
        except (TypeError, ValueError) as exc:
            raise PaymosConfigurationError(str(exc)) from exc

        if payload is None:
            body_bytes: bytes | None = None
        else:
            if not isinstance(payload, Mapping):
                raise PaymosConfigurationError("Request payload must be a JSON object mapping or None.")
            try:
                body_text = json.dumps(
                    payload,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                )
                body_bytes = body_text.encode("utf-8")
            except (TypeError, ValueError, UnicodeEncodeError) as exc:
                raise PaymosConfigurationError(
                    f"Request payload could not be serialized to strict JSON: {exc}"
                ) from exc

        url = f"{self.base_url}{clean_path}{query_str}"
        parsed_target = urlsplit(url)
        if (
            parsed_target.scheme != self._base_origin.scheme
            or parsed_target.netloc != self._base_origin.netloc
        ):
            raise PaymosConfigurationError("Constructed request URL does not match configured base_url origin.")

        retries = self.max_retries if max_retries is None else max_retries
        if isinstance(retries, bool) or not isinstance(retries, int) or retries < 0:
            raise PaymosConfigurationError("max_retries must be a non-negative integer.")

        for attempt in range(retries + 1):
            timestamp = int(self._clock())
            try:
                signed = sign_request(
                    api_key=self._api_key,
                    api_secret=self._api_secret,
                    timestamp=timestamp,
                    method=upper_method,
                    path=clean_path,
                    query=query_str,
                    body=body_bytes if body_bytes is not None else b"",
                )
            except (TypeError, ValueError) as exc:
                raise PaymosConfigurationError(str(exc)) from exc

            headers: dict[str, str] = {
                "Authorization": signed.authorization,
                TIMESTAMP_HEADER: signed.timestamp,
                "Accept": "application/json",
                "User-Agent": self._user_agent,
            }
            if body_bytes is not None:
                headers["Content-Type"] = "application/json"

            http_client = self._ensure_http()
            try:
                async with http_client.stream(
                    method=upper_method,
                    url=url,
                    headers=headers,
                    content=body_bytes,
                ) as response:
                    status_code = int(response.status_code)
                    resp_headers = dict(response.headers.items())
                    raw_bytes = await self._read_bounded_response(response)
            except PaymosError:
                raise
            except httpx.HTTPError as exc:
                if attempt < retries and _is_idempotent_method(upper_method):
                    delay = min(self.base_delay_seconds * (2**attempt), MAX_RETRY_DELAY_SECONDS)
                    if delay > 0:
                        await self._sleep(delay)
                    continue
                safe_msg = redact_secrets(f"Paymos request failed: {exc}", self._secrets())
                raise PaymosError(safe_msg) from None

            should_retry = (
                status_code == 429 and _is_retryable_429_method(upper_method)
            ) or (500 <= status_code <= 599 and _is_idempotent_method(upper_method))

            if attempt < retries and should_retry:
                retry_after = parse_retry_after_seconds(resp_headers)
                backoff = self.base_delay_seconds * (2**attempt)
                delay = min(max(backoff, retry_after or 0.0), MAX_RETRY_DELAY_SECONDS)
                if delay > 0:
                    await self._sleep(delay)
                continue

            if not (200 <= status_code < 300):
                raw_text = raw_bytes.decode("utf-8", errors="replace")
                raise PaymosApiError(
                    status_code,
                    raw_text,
                    resp_headers,
                    secrets=self._secrets(),
                )

            try:
                response_text = raw_bytes.decode("utf-8")
            except UnicodeDecodeError:
                raise PaymosError("Paymos API returned invalid UTF-8 response.") from None

            if not response_text or not response_text.strip():
                return {}

            try:
                return json.loads(response_text, parse_constant=_reject_json_constant)
            except (json.JSONDecodeError, ValueError, RecursionError):
                raise PaymosError("Paymos API returned invalid JSON.") from None

        raise AssertionError("unreachable")  # pragma: no cover

    # -----------------------------------------------------------------------
    # Payment-key (pk_*) operations
    # -----------------------------------------------------------------------

    async def create_invoice(
        self,
        *,
        amount: str,
        currency: str,
        external_order_id: str,
        project_id: str | None = None,
        network: str | None = None,
        customer_fee_percent: int | None = None,
        client_id: str | None = None,
        products: Sequence[InvoiceProductInput | Mapping[str, Any]] | None = None,
    ) -> Invoice:
        """Create a hosted Paymos invoice via ``POST /v1/invoices`` (Payment key ``pk_*``)."""
        self._require_scope("payment", "create_invoice")
        resolved_project = project_id if project_id is not None else self.project_id
        if not resolved_project:
            raise PaymosConfigurationError(
                "Parameter 'project_id' is required (pass it per call or configure default project_id on the client)."
            )

        try:
            validated = CreateInvoiceInput(
                amount=amount,
                currency=currency,
                external_order_id=external_order_id,
                project_id=resolved_project,
                network=network,
                customer_fee_percent=customer_fee_percent,
                client_id=client_id,
                products=[
                    item if isinstance(item, InvoiceProductInput) else InvoiceProductInput.model_validate(item)
                    for item in products
                ]
                if products is not None
                else None,
            )
        except ValidationError as exc:
            raise PaymosConfigurationError(redact_secrets(str(exc), self._secrets())) from exc

        body: dict[str, Any] = {
            "project_id": validated.project_id,
            "amount": validated.amount,
            "currency": validated.currency,
            "external_order_id": validated.external_order_id,
        }
        if validated.network is not None:
            body["network"] = validated.network
        if validated.customer_fee_percent is not None:
            body["customer_fee_percent"] = validated.customer_fee_percent
        if validated.client_id is not None:
            body["client_id"] = validated.client_id
        if validated.products is not None:
            body["products"] = [
                item.model_dump(exclude_none=True) for item in validated.products
            ]

        raw = await self.request("POST", "/v1/invoices", payload=body)
        if not isinstance(raw, dict):
            raise PaymosError("Paymos API returned a non-object response for create_invoice.")
        if raw.get("payment_url") is not None:
            validate_payment_url(raw["payment_url"])
        return self._validate_response(Invoice, raw, "create_invoice")

    async def get_invoice(self, invoice_id: str) -> Invoice:
        """Fetch an invoice by ID via ``GET /v1/invoices/{id}`` (Payment key ``pk_*``)."""
        self._require_scope("payment", "get_invoice")
        try:
            validated = GetInvoiceInput(invoice_id=invoice_id)
        except ValidationError as exc:
            raise PaymosConfigurationError(redact_secrets(str(exc), self._secrets())) from exc

        raw = await self.request("GET", f"/v1/invoices/{encode_path_segment(validated.invoice_id)}")
        if not isinstance(raw, dict):
            raise PaymosError("Paymos API returned a non-object response for get_invoice.")
        if raw.get("payment_url") is not None:
            validate_payment_url(raw["payment_url"])
        return self._validate_response(Invoice, raw, "get_invoice")

    async def list_invoices(
        self,
        *,
        project_id: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        status: str | Sequence[str] | None = None,
        external_order_id: str | None = None,
        created_from: int | None = None,
        created_to: int | None = None,
    ) -> InvoicePage:
        """List invoices via ``GET /v1/invoices`` (Payment key ``pk_*``)."""
        self._require_scope("payment", "list_invoices")
        status_arg: str | list[str] | None
        if status is None or isinstance(status, str):
            status_arg = status
        else:
            status_arg = list(status)

        try:
            validated = ListInvoicesInput(
                project_id=project_id,
                limit=limit,
                cursor=cursor,
                status=status_arg,
                external_order_id=external_order_id,
                created_from=created_from,
                created_to=created_to,
            )
        except ValidationError as exc:
            raise PaymosConfigurationError(redact_secrets(str(exc), self._secrets())) from exc

        filters = validated.model_dump(exclude_none=True)
        raw = await self.request("GET", "/v1/invoices", query=filters)
        if not isinstance(raw, dict):
            raise PaymosError("Paymos API returned a non-object response for list_invoices.")
        return self._validate_response(InvoicePage, raw, "list_invoices")

    async def cancel_invoice(self, invoice_id: str, reason: str) -> Invoice:
        """Cancel an invoice via ``POST /v1/invoices/{id}/cancel`` (Payment key ``pk_*``)."""
        self._require_scope("payment", "cancel_invoice")
        try:
            validated = CancelInvoiceInput(invoice_id=invoice_id, reason=reason)
        except ValidationError as exc:
            raise PaymosConfigurationError(redact_secrets(str(exc), self._secrets())) from exc

        raw = await self.request(
            "POST",
            f"/v1/invoices/{encode_path_segment(validated.invoice_id)}/cancel",
            payload={"reason": validated.reason},
        )
        if not isinstance(raw, dict):
            raise PaymosError("Paymos API returned a non-object response for cancel_invoice.")
        if raw.get("payment_url") is not None:
            validate_payment_url(raw["payment_url"])
        return self._validate_response(Invoice, raw, "cancel_invoice")

    async def create_refund(
        self,
        *,
        invoice_id: str,
        mode: Literal["full", "overpayment"],
        external_order_id: str,
    ) -> Refund:
        """Create a server-calculated refund via ``POST /v1/refunds`` (Payment key ``pk_*``)."""
        self._require_scope("payment", "create_refund")
        try:
            validated = CreateRefundInput(
                invoice_id=invoice_id,
                mode=mode,
                external_order_id=external_order_id,
            )
        except ValidationError as exc:
            raise PaymosConfigurationError(redact_secrets(str(exc), self._secrets())) from exc

        raw = await self.request(
            "POST",
            "/v1/refunds",
            payload={
                "invoice_id": validated.invoice_id,
                "mode": validated.mode,
                "external_order_id": validated.external_order_id,
            },
        )
        if not isinstance(raw, dict):
            raise PaymosError("Paymos API returned a non-object response for create_refund.")
        return self._validate_response(Refund, raw, "create_refund")

    async def list_payment_channels(
        self,
        *,
        project_id: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        status: str | Sequence[str] | None = None,
        external_id: str | None = None,
    ) -> PaymentChannelPage:
        """List payment channels via ``GET /v1/payment-channels`` (Payment key ``pk_*``)."""
        self._require_scope("payment", "list_payment_channels")
        status_arg: str | list[str] | None
        if status is None or isinstance(status, str):
            status_arg = status
        else:
            status_arg = list(status)

        try:
            validated = ListPaymentChannelsInput(
                project_id=project_id,
                limit=limit,
                cursor=cursor,
                status=status_arg,
                external_id=external_id,
            )
        except ValidationError as exc:
            raise PaymosConfigurationError(redact_secrets(str(exc), self._secrets())) from exc

        filters = validated.model_dump(exclude_none=True)
        raw = await self.request("GET", "/v1/payment-channels", query=filters)
        if not isinstance(raw, dict):
            raise PaymosError("Paymos API returned a non-object response for list_payment_channels.")
        return self._validate_response(PaymentChannelPage, raw, "list_payment_channels")

    # -----------------------------------------------------------------------
    # Payout-key (rk_*) operations
    # -----------------------------------------------------------------------

    async def get_balances(self) -> list[Balance]:
        """Retrieve unified available merchant balances via ``GET /v1/balances`` (Payout key ``rk_*``)."""
        self._require_scope("payout", "get_balances")
        raw = await self.request("GET", "/v1/balances")
        if isinstance(raw, list):
            return [self._validate_response(Balance, item, "get_balances") for item in raw]
        if isinstance(raw, Mapping) and isinstance(raw.get("balances"), list):
            return [self._validate_response(Balance, item, "get_balances") for item in raw["balances"]]
        raise PaymosError("Paymos API returned an unexpected response shape for get_balances.")

    async def create_withdrawal(
        self,
        *,
        destination_address: str,
        network: str,
        currency: str,
        amount: str,
        external_order_id: str,
    ) -> Withdrawal:
        """Create a single-recipient withdrawal via ``POST /v1/withdrawals`` (Payout key ``rk_*``)."""
        self._require_scope("payout", "create_withdrawal")
        try:
            validated = CreateWithdrawalInput(
                destination_address=destination_address,
                network=network,
                currency=currency,
                amount=amount,
                external_order_id=external_order_id,
            )
        except ValidationError as exc:
            raise PaymosConfigurationError(redact_secrets(str(exc), self._secrets())) from exc

        raw = await self.request(
            "POST",
            "/v1/withdrawals",
            payload={
                "destination_address": validated.destination_address,
                "network": validated.network,
                "currency": validated.currency,
                "amount": validated.amount,
                "external_order_id": validated.external_order_id,
            },
        )
        if not isinstance(raw, dict):
            raise PaymosError("Paymos API returned a non-object response for create_withdrawal.")
        return self._validate_response(Withdrawal, raw, "create_withdrawal")

    async def get_withdrawal(self, withdrawal_id: str) -> Withdrawal:
        """Fetch a withdrawal by ID via ``GET /v1/withdrawals/{id}`` (Payout key ``rk_*``)."""
        self._require_scope("payout", "get_withdrawal")
        try:
            validated = GetWithdrawalInput(withdrawal_id=withdrawal_id)
        except ValidationError as exc:
            raise PaymosConfigurationError(redact_secrets(str(exc), self._secrets())) from exc

        raw = await self.request("GET", f"/v1/withdrawals/{encode_path_segment(validated.withdrawal_id)}")
        if not isinstance(raw, dict):
            raise PaymosError("Paymos API returned a non-object response for get_withdrawal.")
        return self._validate_response(Withdrawal, raw, "get_withdrawal")

    async def cancel_withdrawal(self, withdrawal_id: str, reason: str) -> Withdrawal:
        """Cancel a withdrawal via ``POST /v1/withdrawals/{id}/cancel`` (Payout key ``rk_*``)."""
        self._require_scope("payout", "cancel_withdrawal")
        try:
            validated = CancelWithdrawalInput(withdrawal_id=withdrawal_id, reason=reason)
        except ValidationError as exc:
            raise PaymosConfigurationError(redact_secrets(str(exc), self._secrets())) from exc

        raw = await self.request(
            "POST",
            f"/v1/withdrawals/{encode_path_segment(validated.withdrawal_id)}/cancel",
            payload={"reason": validated.reason},
        )
        if not isinstance(raw, dict):
            raise PaymosError("Paymos API returned a non-object response for cancel_withdrawal.")
        return self._validate_response(Withdrawal, raw, "cancel_withdrawal")
