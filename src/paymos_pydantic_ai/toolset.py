"""Pydantic AI FunctionToolset for the Paymos Merchant API."""

from __future__ import annotations

import math
import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Any, Literal

import httpx
from pydantic import ValidationError
from pydantic_ai.toolsets import AbstractToolset, FunctionToolset

from .client import AsyncPaymosClient, detect_key_scope
from .constants import (
    DEFAULT_BASE_DELAY_SECONDS,
    DEFAULT_BASE_URL,
    DEFAULT_MAX_RETRIES,
    DEFAULT_TIMEOUT_SECONDS,
    REDACTED,
    USER_AGENT,
)
from .models import InvoiceProductInput
from .signing import (
    PaymosApiError,
    PaymosConfigurationError,
    PaymosError,
    PaymosScopeError,
    mask_api_key,
    normalize_base_url,
    redact_secrets,
    redact_value,
    validate_api_key,
    validate_api_secret,
    validate_user_agent,
)

PAYMENT_TOOL_NAMES: tuple[str, ...] = (
    "create_invoice",
    "get_invoice",
    "list_invoices",
    "cancel_invoice",
    "create_refund",
    "list_payment_channels",
)

PAYOUT_TOOL_NAMES: tuple[str, ...] = (
    "get_balances",
    "create_withdrawal",
    "get_withdrawal",
    "cancel_withdrawal",
)

_CONTROL_OR_C1_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _format_tool_error(exc: Exception, secrets: Sequence[str]) -> dict[str, Any]:
    """Convert any tool failure into a redacted, structured error dictionary.

    Never leaks raw credentials, signing headers, or arbitrary exception internals.
    """
    if isinstance(exc, PaymosApiError):
        return redact_value(exc.to_safe_dict(), secrets)
    if isinstance(exc, PaymosScopeError):
        return {
            "ok": False,
            "code": "key_scope_mismatch",
            "detail": redact_secrets(str(exc), secrets),
        }
    if isinstance(exc, (PaymosConfigurationError, ValidationError, ValueError)):
        return {
            "ok": False,
            "code": "validation_error",
            "detail": redact_secrets(str(exc), secrets),
        }
    if isinstance(exc, PaymosError):
        return {
            "ok": False,
            "code": "paymos_error",
            "detail": redact_secrets(str(exc), secrets),
        }
    return {
        "ok": False,
        "code": "internal_error",
        "detail": "An unexpected error occurred while processing the Paymos tool call.",
    }


class PaymosToolset(FunctionToolset[Any]):
    """Pydantic AI :class:`FunctionToolset` exposing key-scoped Paymos Merchant API tools.

    - **Payment tools** (enabled when a Payment key ``pk_live_*`` / ``pk_test_*`` is configured):
      ``create_invoice``, ``get_invoice``, ``list_invoices``, ``cancel_invoice``,
      ``create_refund``, ``list_payment_channels``.
    - **Payout tools** (strictly opt-in via ``enable_payout_tools=True`` with an explicit
      Payout key ``rk_live_*`` / ``rk_test_*``):
      ``get_balances``, ``create_withdrawal``, ``get_withdrawal``, ``cancel_withdrawal``.

    Every tool validates inputs strictly, uses canonical Paymos HMAC-SHA256 signing,
    and returns structured responses with secret redaction on every error path.
    """

    def __init__(
        self,
        *,
        api_key: str | None = None,
        api_secret: str | None = None,
        project_id: str | None = None,
        payout_api_key: str | None = None,
        payout_api_secret: str | None = None,
        enable_payout_tools: bool = False,
        require_payout_approval: bool = False,
        base_url: str = DEFAULT_BASE_URL,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_delay_seconds: float = DEFAULT_BASE_DELAY_SECONDS,
        user_agent: str = USER_AGENT,
        id: str | None = "paymos",
        payment_client: AsyncPaymosClient | None = None,
        payout_client: AsyncPaymosClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] | None = None,
        sleep: Callable[[float], Awaitable[None]] | None = None,
    ) -> None:
        super().__init__(id=id)

        if not isinstance(enable_payout_tools, bool):
            raise PaymosConfigurationError("enable_payout_tools must be a boolean.")
        if not isinstance(require_payout_approval, bool):
            raise PaymosConfigurationError("require_payout_approval must be a boolean.")

        # Validate project_id unconditionally (even when payment_client is supplied)
        if project_id is None:
            clean_project_id: str | None = None
        else:
            if (
                not isinstance(project_id, str)
                or not project_id.strip()
                or _CONTROL_OR_C1_RE.search(project_id)
            ):
                raise PaymosConfigurationError(
                    "project_id must be a non-empty string without control characters."
                )
            clean_project_id = project_id.strip()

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

        self._owned_clients: list[AsyncPaymosClient] = []
        self._payment_client: AsyncPaymosClient | None = None
        self._payout_client: AsyncPaymosClient | None = None
        self._enable_payout_tools = enable_payout_tools
        self._require_payout_approval = require_payout_approval
        self._default_project_id: str | None = clean_project_id
        self._enter_count: int = 0

        # Validate ALL configuration and key scopes BEFORE constructing any AsyncPaymosClient
        create_payment_client = False
        if payment_client is not None:
            if api_key is not None or api_secret is not None:
                raise PaymosConfigurationError(
                    "Pass either payment_client or api_key/api_secret, not both."
                )
            if payment_client.key_scope != "payment":
                raise PaymosScopeError(
                    "payment_client must use a Paymos Payment API key (pk_live_* or pk_test_*)."
                )
        elif api_key is not None or api_secret is not None:
            if not api_key or not api_secret:
                raise PaymosConfigurationError(
                    "Both api_key and api_secret are required when configuring Payment tools."
                )
            try:
                clean_pay_key = validate_api_key(api_key)
                validate_api_secret(api_secret)
            except ValueError as exc:
                raise PaymosConfigurationError(str(exc)) from exc
            if detect_key_scope(clean_pay_key) != "payment":
                raise PaymosScopeError(
                    "Payment tools require a Paymos Payment API key (pk_live_* or pk_test_*), not a Payout key."
                )
            create_payment_client = True

        create_payout_client = False
        if enable_payout_tools:
            if payout_client is not None:
                if payout_api_key is not None or payout_api_secret is not None:
                    raise PaymosConfigurationError(
                        "Pass either payout_client or payout_api_key/payout_api_secret, not both."
                    )
                if payout_client.key_scope != "payout":
                    raise PaymosScopeError(
                        "payout_client must use a Paymos Payout API key (rk_live_* or rk_test_*)."
                    )
            else:
                if not payout_api_key or not payout_api_secret:
                    raise PaymosConfigurationError(
                        "enable_payout_tools=True requires explicit payout_api_key (rk_live_* or rk_test_*) "
                        "and payout_api_secret (sk_*)."
                    )
                try:
                    clean_payout_key = validate_api_key(payout_api_key)
                    validate_api_secret(payout_api_secret)
                except ValueError as exc:
                    raise PaymosConfigurationError(str(exc)) from exc
                if detect_key_scope(clean_payout_key) != "payout":
                    raise PaymosScopeError(
                        "Payout tools require a Paymos Payout API key (rk_live_* or rk_test_*), not a Payment key."
                    )
                create_payout_client = True

        has_payment = payment_client is not None or create_payment_client
        has_payout = enable_payout_tools and (payout_client is not None or create_payout_client)
        if not has_payment and not has_payout:
            raise PaymosConfigurationError(
                "Configure Payment credentials (api_key/api_secret or payment_client) "
                "or enable_payout_tools=True with Payout credentials."
            )

        if create_payment_client or create_payout_client:
            normalize_base_url(base_url)
            try:
                validate_user_agent(user_agent)
            except ValueError as exc:
                raise PaymosConfigurationError(str(exc)) from exc

        # Instantiate owned clients only after all validations succeed
        if payment_client is not None:
            self._payment_client = payment_client
            if self._default_project_id is None and payment_client.project_id is not None:
                self._default_project_id = payment_client.project_id
        elif create_payment_client:
            assert api_key is not None and api_secret is not None
            client = AsyncPaymosClient(
                api_key=api_key,
                api_secret=api_secret,
                project_id=clean_project_id,
                base_url=base_url,
                timeout_seconds=timeout_seconds,
                max_retries=max_retries,
                base_delay_seconds=base_delay_seconds,
                user_agent=user_agent,
                transport=transport,
                clock=clock,
                sleep=sleep,
            )
            self._payment_client = client
            self._owned_clients.append(client)

        if enable_payout_tools:
            if payout_client is not None:
                self._payout_client = payout_client
            elif create_payout_client:
                assert payout_api_key is not None and payout_api_secret is not None
                p_client = AsyncPaymosClient(
                    api_key=payout_api_key,
                    api_secret=payout_api_secret,
                    base_url=base_url,
                    timeout_seconds=timeout_seconds,
                    max_retries=max_retries,
                    base_delay_seconds=base_delay_seconds,
                    user_agent=user_agent,
                    transport=transport,
                    clock=clock,
                    sleep=sleep,
                )
                self._payout_client = p_client
                self._owned_clients.append(p_client)

        self._secret_values: tuple[str, ...] = tuple(
            s
            for s in (
                api_key,
                api_secret,
                payout_api_key,
                payout_api_secret,
                *(self._payment_client._secrets() if self._payment_client is not None else ()),
                *(self._payout_client._secrets() if self._payout_client is not None else ()),
            )
            if isinstance(s, str) and s
        )

        self._register_tools()

    def __repr__(self) -> str:
        payment_key = (
            mask_api_key(self._payment_client._api_key) if self._payment_client is not None else None
        )
        payout_key = (
            mask_api_key(self._payout_client._api_key) if self._payout_client is not None else None
        )
        return (
            f"PaymosToolset("
            f"id={self.id!r}, "
            f"payment_key={payment_key!r}, "
            f"payout_enabled={self._enable_payout_tools!r}, "
            f"payout_key={payout_key!r}, "
            f"secrets={REDACTED!r})"
        )

    def __str__(self) -> str:
        return self.__repr__()

    @property
    def payment_client(self) -> AsyncPaymosClient | None:
        """The configured Payment-scoped (``pk_*``) client, if any."""
        return self._payment_client

    @property
    def payout_client(self) -> AsyncPaymosClient | None:
        """The configured Payout-scoped (``rk_*``) client, if opt-in payout tools are enabled."""
        return self._payout_client

    @property
    def payout_tools_enabled(self) -> bool:
        """Return ``True`` when opt-in Payout tools are registered on this toolset."""
        return self._enable_payout_tools and self._payout_client is not None

    @property
    def tool_names(self) -> tuple[str, ...]:
        """Return registered tool names in registration order."""
        return tuple(self.tools.keys())

    async def __aenter__(self) -> PaymosToolset:
        self._enter_count += 1
        return self

    async def __aexit__(self, *_exc: object) -> None:
        if self._enter_count > 0:
            self._enter_count -= 1
        if self._enter_count == 0:
            await self.aclose()

    async def aclose(self) -> None:
        """Close all ``AsyncPaymosClient`` instances owned by this toolset."""
        for client in self._owned_clients:
            await client.aclose()

    def _register_tools(self) -> None:
        if self._payment_client is not None:
            self._register_payment_tools(self._payment_client)
        if self._enable_payout_tools and self._payout_client is not None:
            self._register_payout_tools(self._payout_client)

    def _register_payment_tools(self, client: AsyncPaymosClient) -> None:
        secrets = self._secret_values

        @self.tool_plain(name="create_invoice")
        async def create_invoice(
            amount: str,
            currency: str,
            external_order_id: str,
            project_id: str | None = None,
            network: str | None = None,
            customer_fee_percent: int | None = None,
            client_id: str | None = None,
            products: list[InvoiceProductInput] | None = None,
        ) -> dict[str, Any]:
            """Create a hosted Paymos crypto checkout invoice (POST /v1/invoices).

            Accepts 4 stablecoins (USDT, USDC, USD1, DAI) and 1 gold-backed asset (XAUT)
            across 13 deposit networks, or prices invoices in 45 fiat currencies (omit
            ``network`` when pricing in fiat). ``external_order_id`` provides per-project
            idempotency and must not start with ``wgt_``.

            Args:
                amount: Strictly positive decimal amount string (e.g. '49.00').
                currency: Currency code (USDT, USDC, USD1, DAI, XAUT, or 45 fiat codes such as USD, EUR).
                external_order_id: Unique merchant order ID (1-128 UTF-16 code units, not starting with 'wgt_').
                project_id: Paymos project ID (e.g. 'prj_...'). Uses the configured default when omitted.
                network: Optional deposit network for crypto invoices (TRC20/TRON, ERC20/ETH, BEP20/BSC,
                    POLYGON, ARBITRUM, OPTIMISM, BASE, AVAX/AVALANCHE, SOL/SOLANA, TON, NEAR, SUI, PLASMA).
                    Omit for fiat-priced invoices.
                customer_fee_percent: Optional percentage (0-100) of the Paymos processing fee passed to the payer.
                client_id: Optional merchant customer identifier (up to 200 UTF-16 code units).
                products: Optional list of 1 to 50 checkout line items.
            """
            try:
                invoice = await client.create_invoice(
                    amount=amount,
                    currency=currency,
                    external_order_id=external_order_id,
                    project_id=project_id if project_id is not None else self._default_project_id,
                    network=network,
                    customer_fee_percent=customer_fee_percent,
                    client_id=client_id,
                    products=products,
                )
                return {"ok": True, "invoice": invoice.model_dump(exclude_none=True)}
            except Exception as exc:
                return _format_tool_error(exc, secrets)

        @self.tool_plain(name="get_invoice")
        async def get_invoice(invoice_id: str) -> dict[str, Any]:
            """Fetch a single Paymos invoice by ID (GET /v1/invoices/{id}).

            Args:
                invoice_id: Paymos invoice identifier (e.g. 'inv_...').
            """
            try:
                invoice = await client.get_invoice(invoice_id)
                return {"ok": True, "invoice": invoice.model_dump(exclude_none=True)}
            except Exception as exc:
                return _format_tool_error(exc, secrets)

        @self.tool_plain(name="list_invoices")
        async def list_invoices(
            project_id: str | None = None,
            limit: int | None = None,
            cursor: str | None = None,
            status: list[str] | None = None,
            external_order_id: str | None = None,
            created_from: int | None = None,
            created_to: int | None = None,
        ) -> dict[str, Any]:
            """List Paymos invoices with optional cursor pagination and filters (GET /v1/invoices).

            Args:
                project_id: Optional Paymos project ID filter.
                limit: Optional page size between 1 and 100.
                cursor: Optional pagination cursor returned by a previous page.
                status: Optional list of invoice statuses (awaiting_client, awaiting_payment,
                    confirming, underpaid_waiting, paid, paid_over, underpaid, expired, cancelled).
                external_order_id: Optional merchant external order ID filter.
                created_from: Optional lower bound creation Unix timestamp in seconds.
                created_to: Optional upper bound creation Unix timestamp in seconds.
            """
            try:
                page = await client.list_invoices(
                    project_id=project_id,
                    limit=limit,
                    cursor=cursor,
                    status=status,
                    external_order_id=external_order_id,
                    created_from=created_from,
                    created_to=created_to,
                )
                return {
                    "ok": True,
                    "items": [item.model_dump(exclude_none=True) for item in page.items],
                    "next_cursor": page.next_cursor,
                }
            except Exception as exc:
                return _format_tool_error(exc, secrets)

        @self.tool_plain(name="cancel_invoice")
        async def cancel_invoice(invoice_id: str, reason: str) -> dict[str, Any]:
            """Cancel an active Paymos invoice with a mandatory reason (POST /v1/invoices/{id}/cancel).

            Args:
                invoice_id: Paymos invoice identifier to cancel.
                reason: Non-empty cancellation reason (1 to 500 UTF-16 code units).
            """
            try:
                invoice = await client.cancel_invoice(invoice_id, reason)
                return {"ok": True, "invoice": invoice.model_dump(exclude_none=True)}
            except Exception as exc:
                return _format_tool_error(exc, secrets)

        @self.tool_plain(name="create_refund")
        async def create_refund(
            invoice_id: str,
            mode: Literal["full", "overpayment"],
            external_order_id: str,
        ) -> dict[str, Any]:
            """Create a server-calculated Paymos invoice refund (POST /v1/refunds).

            Refund amount, asset, network, and recipient address (the sender of the first
            saved deposit on the invoice) are calculated strictly by Paymos.

            Args:
                invoice_id: Paymos invoice identifier to refund.
                mode: Refund mode: 'full' or 'overpayment'.
                external_order_id: Unique merchant refund identifier for idempotency.
            """
            try:
                refund = await client.create_refund(
                    invoice_id=invoice_id,
                    mode=mode,
                    external_order_id=external_order_id,
                )
                return {"ok": True, "refund": refund.model_dump(exclude_none=True)}
            except Exception as exc:
                return _format_tool_error(exc, secrets)

        @self.tool_plain(name="list_payment_channels")
        async def list_payment_channels(
            project_id: str | None = None,
            limit: int | None = None,
            cursor: str | None = None,
            status: list[str] | None = None,
            external_id: str | None = None,
        ) -> dict[str, Any]:
            """List permanent Paymos payment channels (GET /v1/payment-channels).

            Args:
                project_id: Optional Paymos project ID filter.
                limit: Optional page size between 1 and 100.
                cursor: Optional pagination cursor returned by a previous page.
                status: Optional list of channel statuses ('active', 'blocked', 'provisioning').
                external_id: Optional customer external identifier filter.
            """
            try:
                page = await client.list_payment_channels(
                    project_id=project_id,
                    limit=limit,
                    cursor=cursor,
                    status=status,
                    external_id=external_id,
                )
                return {
                    "ok": True,
                    "items": [item.model_dump(exclude_none=True) for item in page.items],
                    "next_cursor": page.next_cursor,
                }
            except Exception as exc:
                return _format_tool_error(exc, secrets)

    def _register_payout_tools(self, client: AsyncPaymosClient) -> None:
        secrets = self._secret_values
        approval = self._require_payout_approval

        @self.tool_plain(name="get_balances")
        async def get_balances() -> dict[str, Any]:
            """Retrieve unified available merchant balances per asset (GET /v1/balances).

            Uses the opt-in Payout API key (rk_*). Read-only; never initiates outbound transfers.
            """
            try:
                balances = await client.get_balances()
                return {
                    "ok": True,
                    "balances": [item.model_dump(exclude_none=True) for item in balances],
                }
            except Exception as exc:
                return _format_tool_error(exc, secrets)

        @self.tool_plain(name="create_withdrawal", requires_approval=approval)
        async def create_withdrawal(
            destination_address: str,
            network: str,
            currency: str,
            amount: str,
            external_order_id: str,
        ) -> dict[str, Any]:
            """Create a single-recipient Paymos withdrawal (POST /v1/withdrawals).

            Requires the opt-in Payout API key (rk_*). Supports 11 withdrawal networks
            (TRC20/TRON, ERC20/ETH, BEP20/BSC, POLYGON, ARBITRUM, OPTIMISM, BASE,
            AVAX/AVALANCHE, SOL/SOLANA, TON, PLASMA). NEAR and SUI are deposit-only.
            No Paymos withdrawal commission applies (subsidised network fee only).

            Args:
                destination_address: Recipient blockchain wallet address.
                network: Withdrawal network rail (11 supported payout networks; NEAR and SUI are deposit-only).
                currency: Asset symbol: USDT, USDC, USD1, DAI (stablecoins) or XAUT (gold-backed asset).
                amount: Strictly positive withdrawal amount as a decimal string (e.g. '50.00').
                external_order_id: Unique merchant payout identifier for idempotency.
            """
            try:
                withdrawal = await client.create_withdrawal(
                    destination_address=destination_address,
                    network=network,
                    currency=currency,
                    amount=amount,
                    external_order_id=external_order_id,
                )
                return {"ok": True, "withdrawal": withdrawal.model_dump(exclude_none=True)}
            except Exception as exc:
                return _format_tool_error(exc, secrets)

        @self.tool_plain(name="get_withdrawal")
        async def get_withdrawal(withdrawal_id: str) -> dict[str, Any]:
            """Fetch a Paymos withdrawal by ID (GET /v1/withdrawals/{id}).

            Args:
                withdrawal_id: Paymos withdrawal identifier (e.g. 'wdr_...').
            """
            try:
                withdrawal = await client.get_withdrawal(withdrawal_id)
                return {"ok": True, "withdrawal": withdrawal.model_dump(exclude_none=True)}
            except Exception as exc:
                return _format_tool_error(exc, secrets)

        @self.tool_plain(name="cancel_withdrawal", requires_approval=approval)
        async def cancel_withdrawal(withdrawal_id: str, reason: str) -> dict[str, Any]:
            """Cancel a Paymos withdrawal with a mandatory reason (POST /v1/withdrawals/{id}/cancel).

            Args:
                withdrawal_id: Paymos withdrawal identifier to cancel.
                reason: Non-empty cancellation reason (1 to 500 UTF-16 code units).
            """
            try:
                withdrawal = await client.cancel_withdrawal(withdrawal_id, reason)
                return {"ok": True, "withdrawal": withdrawal.model_dump(exclude_none=True)}
            except Exception as exc:
                return _format_tool_error(exc, secrets)


def create_paymos_toolset(
    *,
    api_key: str | None = None,
    api_secret: str | None = None,
    project_id: str | None = None,
    payout_api_key: str | None = None,
    payout_api_secret: str | None = None,
    enable_payout_tools: bool = False,
    require_payout_approval: bool = False,
    base_url: str = DEFAULT_BASE_URL,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    max_retries: int = DEFAULT_MAX_RETRIES,
    base_delay_seconds: float = DEFAULT_BASE_DELAY_SECONDS,
    user_agent: str = USER_AGENT,
    tool_prefix: str | None = None,
    id: str | None = "paymos",
    payment_client: AsyncPaymosClient | None = None,
    payout_client: AsyncPaymosClient | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    clock: Callable[[], float] | None = None,
    sleep: Callable[[float], Awaitable[None]] | None = None,
) -> AbstractToolset[Any]:
    """Create a ready-to-use Pydantic AI :class:`FunctionToolset` for Paymos.

    Returns a :class:`PaymosToolset` directly, or a ``PrefixedToolset`` wrapping it
    when ``tool_prefix`` is specified (for example ``tool_prefix="paymos"``, which
    exposes ``paymos_create_invoice``, ``paymos_get_invoice``, etc.).
    """
    clean_prefix: str | None = None
    if tool_prefix is not None:
        if not isinstance(tool_prefix, str) or not tool_prefix.strip().rstrip("_"):
            raise PaymosConfigurationError("tool_prefix must be a non-empty string when provided.")
        clean_prefix = tool_prefix.strip().rstrip("_")

    toolset = PaymosToolset(
        api_key=api_key,
        api_secret=api_secret,
        project_id=project_id,
        payout_api_key=payout_api_key,
        payout_api_secret=payout_api_secret,
        enable_payout_tools=enable_payout_tools,
        require_payout_approval=require_payout_approval,
        base_url=base_url,
        timeout_seconds=timeout_seconds,
        max_retries=max_retries,
        base_delay_seconds=base_delay_seconds,
        user_agent=user_agent,
        id=id,
        payment_client=payment_client,
        payout_client=payout_client,
        transport=transport,
        clock=clock,
        sleep=sleep,
    )
    if clean_prefix is not None:
        return toolset.prefixed(clean_prefix)
    return toolset
