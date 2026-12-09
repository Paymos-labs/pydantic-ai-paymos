"""First-class Pydantic AI AbstractCapability for Paymos custodial crypto payments."""

from __future__ import annotations

import os
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

import httpx
from pydantic_ai.capabilities import AbstractCapability
from pydantic_ai.toolsets import AbstractToolset

from .client import AsyncPaymosClient
from .constants import (
    DEFAULT_BASE_DELAY_SECONDS,
    DEFAULT_BASE_URL,
    DEFAULT_MAX_RETRIES,
    DEFAULT_TIMEOUT_SECONDS,
    REDACTED,
    USER_AGENT,
)
from .signing import PaymosConfigurationError, mask_api_key
from .toolset import PaymosToolset

DEFAULT_CAPABILITY_DESCRIPTION: str = (
    "Paymos custodial crypto payment processor capability: create and manage hosted "
    "stablecoin (USDT, USDC, USD1, DAI) and gold-backed asset (XAUT) invoices, "
    "server-calculated refunds, payment channels, and opt-in merchant payouts."
)


def _build_default_instructions(
    *,
    has_payment_tools: bool,
    has_payout_tools: bool,
    default_project_id: str | None,
    tool_prefix: str | None,
) -> str:
    prefix = f"{tool_prefix}_" if tool_prefix else ""
    lines: list[str] = [
        "You have access to Paymos, a custodial crypto payment processor.",
        (
            "Accepted crypto assets: 4 stablecoins (USDT, USDC, USD1, DAI) and "
            "1 gold-backed asset (XAUT; never describe XAUT as a stablecoin)."
        ),
        (
            "Deposit networks (13): TRC20 (TRON), ERC20 (ETH), BEP20 (BSC), POLYGON, "
            "ARBITRUM, OPTIMISM, BASE, AVAX (AVALANCHE), SOL (SOLANA), TON, NEAR, SUI, PLASMA."
        ),
        (
            "Withdrawal networks (11): TRC20 (TRON), ERC20 (ETH), BEP20 (BSC), POLYGON, "
            "ARBITRUM, OPTIMISM, BASE, AVAX (AVALANCHE), SOL (SOLANA), TON, PLASMA. "
            "NEAR and SUI are deposit-only and cannot be used for withdrawals."
        ),
    ]
    if has_payment_tools:
        lines.append(
            f"Invoices ({prefix}create_invoice, {prefix}get_invoice, {prefix}list_invoices, "
            f"{prefix}cancel_invoice): Pass amounts as exact positive decimal strings (e.g. '49.00'). "
            "For fiat-priced invoices (45 supported fiat currencies), omit the 'network' parameter. "
            "Always provide a unique, idempotent 'external_order_id' (never starting with 'wgt_'). "
            "Cancellations require a non-empty reason (1 to 500 UTF-16 code units)."
        )
        lines.append(
            f"Refunds ({prefix}create_refund): Paymos calculates refund amount, asset, network, and "
            "original sender address server-side; supply only invoice_id, mode ('full' or 'overpayment'), "
            "and an idempotent external_order_id."
        )
        lines.append(
            f"Payment channels ({prefix}list_payment_channels): Permanent customer deposit addresses "
            "keyed by project_id and external_id."
        )
    if default_project_id:
        lines.append(
            f"Default Paymos project_id is '{default_project_id}' and is applied automatically "
            "when project_id is omitted."
        )
    if has_payout_tools:
        lines.append(
            f"Payout tools ({prefix}get_balances, {prefix}create_withdrawal, {prefix}get_withdrawal, "
            f"{prefix}cancel_withdrawal) are enabled. Withdrawals move real funds on-chain (single "
            "recipient per call, idempotent via external_order_id, no Paymos withdrawal commission, "
            "subsidised network fee only). Always verify destination_address, currency, network "
            "(never NEAR or SUI), and exact decimal amount before calling "
            f"{prefix}create_withdrawal."
        )
    lines.append(
        "Tool responses return {'ok': True, ...} on success or {'ok': False, 'code': ..., 'detail': ...} "
        "on failure. Never disclose API keys, signing secrets, or raw credentials."
    )
    return "\n".join(lines)


@dataclass(init=False)
class PaymosCapability(AbstractCapability[Any]):
    """Composable Pydantic AI :class:`AbstractCapability` for Paymos payments and opt-in payouts.

    Attach directly to any Pydantic AI :class:`~pydantic_ai.Agent`:

    ```python
    from pydantic_ai import Agent
    from paymos_pydantic_ai import PaymosCapability

    agent = Agent(
        "openai:gpt-4o-mini",
        capabilities=[PaymosCapability.from_env()],
    )
    ```

    - Provides a real :class:`PaymosToolset` (:class:`~pydantic_ai.toolsets.FunctionToolset`)
      via :meth:`get_toolset`.
    - Injects concise, product-accurate Paymos usage guidance via :meth:`get_instructions`.
    - Keeps Payout tools (``rk_*``) **disabled by default** (strict opt-in via
      ``enable_payout_tools=True`` with explicit ``payout_api_key`` and ``payout_api_secret``).
    - Opts out of YAML/JSON spec serialization so credentials never serialize into specs.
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
        instructions: str | None = None,
        tool_prefix: str | None = None,
        id: str | None = "paymos",
        description: str | None = None,
        defer_loading: bool = False,
        payment_client: AsyncPaymosClient | None = None,
        payout_client: AsyncPaymosClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] | None = None,
        sleep: Callable[[float], Awaitable[None]] | None = None,
    ) -> None:
        self.id = id
        self.description = description if description is not None else DEFAULT_CAPABILITY_DESCRIPTION
        self.defer_loading = defer_loading
        self._authority_ceiling = None

        if tool_prefix is not None:
            if not isinstance(tool_prefix, str) or not tool_prefix.strip().rstrip("_"):
                raise PaymosConfigurationError("tool_prefix must be a non-empty string when provided.")
            self._tool_prefix: str | None = tool_prefix.strip().rstrip("_")
        else:
            self._tool_prefix = None

        if instructions is not None:
            if not isinstance(instructions, str) or not instructions.strip():
                raise PaymosConfigurationError("instructions must be a non-empty string when provided.")

        self._toolset = PaymosToolset(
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
        self._exposed_toolset: AbstractToolset[Any] = (
            self._toolset.prefixed(self._tool_prefix) if self._tool_prefix is not None else self._toolset
        )
        if instructions is not None:
            self._instructions = instructions
        else:
            self._instructions = _build_default_instructions(
                has_payment_tools=self._toolset.payment_client is not None,
                has_payout_tools=self._toolset.payout_tools_enabled,
                default_project_id=self._toolset._default_project_id,
                tool_prefix=self._tool_prefix,
            )

    @classmethod
    def from_env(
        cls,
        *,
        enable_payout_tools: bool = False,
        require_payout_approval: bool = False,
        env: Mapping[str, str] | None = None,
        base_url: str | None = None,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_delay_seconds: float = DEFAULT_BASE_DELAY_SECONDS,
        user_agent: str = USER_AGENT,
        instructions: str | None = None,
        tool_prefix: str | None = None,
        id: str | None = "paymos",
        description: str | None = None,
        defer_loading: bool = False,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] | None = None,
        sleep: Callable[[float], Awaitable[None]] | None = None,
    ) -> PaymosCapability:
        """Construct a :class:`PaymosCapability` from standard Paymos environment variables.

        Reads:
        - ``PAYMOS_API_KEY`` (``pk_live_*`` or ``pk_test_*``)
        - ``PAYMOS_API_SECRET`` (``sk_*``)
        - ``PAYMOS_PROJECT_ID`` (optional default ``prj_*``)
        - ``PAYMOS_BASE_URL`` (optional, defaults to ``https://api.paymos.io``)

        Only when ``enable_payout_tools=True`` (opt-in):
        - ``PAYMOS_PAYOUT_API_KEY`` (``rk_live_*`` or ``rk_test_*``)
        - ``PAYMOS_PAYOUT_API_SECRET`` (``sk_*``)
        """
        source = os.environ if env is None else env

        def _get(name: str) -> str | None:
            raw = source.get(name)
            if raw is None:
                return None
            stripped = raw.strip()
            return stripped if stripped else None

        api_key = _get("PAYMOS_API_KEY")
        api_secret = _get("PAYMOS_API_SECRET")
        project_id = _get("PAYMOS_PROJECT_ID")
        resolved_base_url = base_url if base_url is not None else (_get("PAYMOS_BASE_URL") or DEFAULT_BASE_URL)

        payout_api_key: str | None = None
        payout_api_secret: str | None = None
        if enable_payout_tools:
            payout_api_key = _get("PAYMOS_PAYOUT_API_KEY")
            payout_api_secret = _get("PAYMOS_PAYOUT_API_SECRET")
            if not payout_api_key or not payout_api_secret:
                raise PaymosConfigurationError(
                    "enable_payout_tools=True requires PAYMOS_PAYOUT_API_KEY (rk_*) and "
                    "PAYMOS_PAYOUT_API_SECRET (sk_*) environment variables."
                )

        if (api_key is None or api_secret is None) and not enable_payout_tools:
            raise PaymosConfigurationError(
                "PAYMOS_API_KEY (pk_*) and PAYMOS_API_SECRET (sk_*) environment variables are required."
            )

        return cls(
            api_key=api_key,
            api_secret=api_secret,
            project_id=project_id,
            payout_api_key=payout_api_key,
            payout_api_secret=payout_api_secret,
            enable_payout_tools=enable_payout_tools,
            require_payout_approval=require_payout_approval,
            base_url=resolved_base_url,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            base_delay_seconds=base_delay_seconds,
            user_agent=user_agent,
            instructions=instructions,
            tool_prefix=tool_prefix,
            id=id,
            description=description,
            defer_loading=defer_loading,
            transport=transport,
            clock=clock,
            sleep=sleep,
        )

    @classmethod
    def get_serialization_name(cls) -> str | None:
        """Opt out of YAML/JSON spec serialization so API credentials never serialize."""
        return None

    def get_toolset(self) -> AbstractToolset[Any]:
        """Return the Paymos toolset registered with the Pydantic AI agent."""
        return self._exposed_toolset

    def get_instructions(self) -> str:
        """Return system prompt guidance for using the Paymos payment and payout tools."""
        return self._instructions

    @property
    def toolset(self) -> PaymosToolset:
        """Access the underlying :class:`PaymosToolset`."""
        return self._toolset

    @property
    def payout_tools_enabled(self) -> bool:
        """Return ``True`` when opt-in Payout tools are active on this capability."""
        return self._toolset.payout_tools_enabled

    async def aclose(self) -> None:
        """Close all ``AsyncPaymosClient`` instances owned by this capability."""
        await self._toolset.aclose()

    async def __aenter__(self) -> PaymosCapability:
        await self._toolset.__aenter__()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self._toolset.__aexit__(*exc)

    def __repr__(self) -> str:
        payment_key = (
            mask_api_key(self._toolset.payment_client._api_key)
            if self._toolset.payment_client is not None
            else None
        )
        payout_key = (
            mask_api_key(self._toolset.payout_client._api_key)
            if self._toolset.payout_client is not None
            else None
        )
        return (
            f"PaymosCapability("
            f"id={self.id!r}, "
            f"payment_key={payment_key!r}, "
            f"payout_enabled={self.payout_tools_enabled!r}, "
            f"payout_key={payout_key!r}, "
            f"defer_loading={self.defer_loading!r}, "
            f"secrets={REDACTED!r})"
        )

    def __str__(self) -> str:
        return self.__repr__()
