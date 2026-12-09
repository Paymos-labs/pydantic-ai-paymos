"""Strict Pydantic v2 request/input schemas and wire response models for the Paymos Merchant API."""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .constants import (
    CRYPTO_ASSET_SET,
    INVOICE_STATUS_SET,
    PAYMENT_CHANNEL_STATUS_SET,
    SUPPORTED_CURRENCY_SET,
    normalize_deposit_network,
    normalize_withdrawal_network,
)
from .signing import utf16_len

_MAX_INT32 = 2_147_483_647
_MAX_INVOICE_EXTERNAL_ORDER_ID_UTF16 = 128
_MAX_WITHDRAWAL_EXTERNAL_ORDER_ID_UTF16 = 200
_MAX_CLIENT_ID_UTF16 = 200
_MAX_CANCEL_REASON_UTF16 = 500
_MAX_PRODUCT_TITLE_CHARS = 200
_MAX_PRODUCT_DESCRIPTION_CHARS = 2000

_NON_NEGATIVE_DECIMAL_RE = re.compile(r"^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$", re.ASCII)
_POSITIVE_DIGIT_RE = re.compile(r"[1-9]", re.ASCII)
_CONTROL_OR_C1_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def is_valid_non_negative_decimal_amount(value: str) -> bool:
    """Validate a non-negative decimal string (1..20 integer digits, 0..18 fractional digits)."""
    if not isinstance(value, str):
        return False
    return bool(_NON_NEGATIVE_DECIMAL_RE.fullmatch(value))


def is_valid_positive_decimal_amount(value: str) -> bool:
    """Validate a strictly positive decimal string (1..20 integer digits, 0..18 fractional digits)."""
    if not is_valid_non_negative_decimal_amount(value):
        return False
    return bool(_POSITIVE_DIGIT_RE.search(value))


def _validate_no_control_chars(value: str, field_name: str) -> str:
    if "\x00" in value or _CONTROL_OR_C1_RE.search(value):
        raise ValueError(f"{field_name} must not contain control characters or NUL bytes.")
    return value


def _validate_safe_path_id(value: str, field_name: str) -> str:
    _validate_no_control_chars(value, field_name)
    if not value:
        raise ValueError(f"{field_name} must be a non-empty string.")
    if not value.isascii():
        raise ValueError(f"{field_name} must contain only ASCII characters.")
    if any(ch.isspace() for ch in value):
        raise ValueError(f"{field_name} must not contain whitespace.")
    if (
        value == "."
        or ".." in value
        or "%" in value
        or ";" in value
        or "/" in value
        or "\\" in value
        or "?" in value
        or "#" in value
    ):
        raise ValueError(f"{field_name} contains disallowed path characters.")
    return value


def _validate_cancel_reason(value: str) -> str:
    _validate_no_control_chars(value, "reason")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("Cancellation reason must be a non-empty string (1 to 500 UTF-16 code units).")
    if utf16_len(cleaned) > _MAX_CANCEL_REASON_UTF16:
        raise ValueError(
            f"Cancellation reason must be at most {_MAX_CANCEL_REASON_UTF16} UTF-16 code units."
        )
    return cleaned


# ---------------------------------------------------------------------------
# Wire response models (extra="allow" for forward-compatible additive fields)
# ---------------------------------------------------------------------------


class ProblemErrorItem(BaseModel):
    """Individual validation issue inside an RFC 9457 Paymos ProblemDetails response."""

    model_config = ConfigDict(extra="allow")

    code: str | None = None
    field: str | None = None
    message: str | None = None


class ProblemDetails(BaseModel):
    """RFC 9457 Paymos Merchant API ProblemDetails error payload."""

    model_config = ConfigDict(extra="allow")

    type: str | None = None
    title: str | None = None
    status: int | None = None
    detail: str | None = None
    code: str | None = None
    field: str | None = None
    trace_id: str | None = None
    errors: list[ProblemErrorItem] = Field(default_factory=list)

    @field_validator("errors", mode="before")
    @classmethod
    def _coerce_null_errors(cls, value: Any) -> Any:
        return [] if value is None else value


class InvoiceProduct(BaseModel):
    """Checkout line item returned on a Paymos invoice order."""

    model_config = ConfigDict(extra="allow")

    title: str
    quantity: int
    unit_amount: str
    description: str | None = None


class InvoiceOrder(BaseModel):
    """Order metadata returned inside a Paymos invoice."""

    model_config = ConfigDict(extra="allow")

    external_id: str
    amount: str
    currency: str
    client_id: str | None = None
    network: str | None = None
    products: list[InvoiceProduct] | None = None


class InvoiceTransfer(BaseModel):
    """On-chain transfer record associated with a Paymos invoice."""

    model_config = ConfigDict(extra="allow")

    tx_hash: str
    amount: str
    status: str
    created_at: int
    confirmed_at: int | None = None
    required_confirmations: int | None = None
    estimated_confirmation_at: int | None = None
    explorer_url: str | None = None


class InvoicePayment(BaseModel):
    """Locked crypto payment details for a Paymos invoice."""

    model_config = ConfigDict(extra="allow")

    currency: str
    network: str
    chain_id: int | None = None
    expected: str
    contract_address: str | None = None
    address: str | None = None
    exchange_rate: str | None = None
    paid: str | None = None
    remaining: str | None = None
    fee: str | None = None
    net: str | None = None
    transfers: list[InvoiceTransfer] = Field(default_factory=list)

    @field_validator("transfers", mode="before")
    @classmethod
    def _coerce_null_transfers(cls, value: Any) -> Any:
        return [] if value is None else value


class Invoice(BaseModel):
    """Paymos hosted checkout invoice returned by ``/v1/invoices``."""

    model_config = ConfigDict(extra="allow")

    invoice_id: str
    project_id: str
    status: str
    is_final: bool
    is_test: bool
    payment_url: str
    order: InvoiceOrder
    created_at: int
    updated_at: int
    payment: InvoicePayment | None = None
    expires_at: int | None = None
    completed_at: int | None = None
    paid_late_at: int | None = None


class InvoiceListItem(BaseModel):
    """Summary invoice item returned by ``GET /v1/invoices``."""

    model_config = ConfigDict(extra="allow")

    invoice_id: str
    project_id: str
    external_order_id: str
    status: str
    is_final: bool
    is_test: bool
    amount: str
    currency: str
    created_at: int
    client_id: str | None = None
    network: str | None = None
    expires_at: int | None = None
    completed_at: int | None = None
    paid_late_at: int | None = None


class InvoicePage(BaseModel):
    """Cursor-paginated page of invoices returned by ``GET /v1/invoices``."""

    model_config = ConfigDict(extra="allow")

    items: list[InvoiceListItem] = Field(default_factory=list)
    next_cursor: str | None = None


class Refund(BaseModel):
    """Server-calculated Paymos invoice refund returned by ``POST /v1/refunds``."""

    model_config = ConfigDict(extra="allow")

    withdrawal_id: str
    invoice_id: str
    mode: Literal["full", "overpayment"]
    status: str
    amount: str
    currency: str
    network: str
    first_sender: str
    created_at: int
    external_order_id: str | None = None
    is_final: bool | None = None
    is_test: bool | None = None
    destination_address: str | None = None
    type: str | None = None
    project_id: str | None = None
    fee: str | None = None
    tx_hash: str | None = None
    explorer_url: str | None = None
    completed_at: int | None = None
    failed_at: int | None = None
    cancelled_at: int | None = None


class PaymentChannelToken(BaseModel):
    """Accepted token configuration on a Paymos payment channel rail."""

    model_config = ConfigDict(extra="allow")

    symbol: str
    minimum_deposit: str | None = None


class PaymentChannelNetwork(BaseModel):
    """Deposit address and token list for one network rail of a payment channel."""

    model_config = ConfigDict(extra="allow")

    network: str
    status: str
    tokens: list[PaymentChannelToken] = Field(default_factory=list)
    address: str | None = None


class PaymentChannel(BaseModel):
    """Permanent multi-network customer deposit channel returned by ``/v1/payment-channels``."""

    model_config = ConfigDict(extra="allow")

    id: str
    project_id: str
    external_id: str
    status: str
    is_accepting_payments: bool
    is_fully_provisioned: bool
    is_test: bool
    applied_fee_percent: float
    customer_fee_percent: int
    networks: list[PaymentChannelNetwork] = Field(default_factory=list)
    created_at: int
    updated_at: int


class PaymentChannelPage(BaseModel):
    """Cursor-paginated page of payment channels returned by ``GET /v1/payment-channels``."""

    model_config = ConfigDict(extra="allow")

    items: list[PaymentChannel] = Field(default_factory=list)
    next_cursor: str | None = None


class Balance(BaseModel):
    """Unified available merchant balance for a single Paymos crypto asset."""

    model_config = ConfigDict(extra="allow")

    currency: str
    available: str


class Withdrawal(BaseModel):
    """Single-recipient merchant withdrawal returned by ``/v1/withdrawals``."""

    model_config = ConfigDict(extra="allow")

    withdrawal_id: str
    external_order_id: str
    status: str
    is_final: bool
    is_test: bool
    amount: str
    currency: str
    network: str
    destination_address: str
    created_at: int
    fee: str | None = None
    tx_hash: str | None = None
    explorer_url: str | None = None
    completed_at: int | None = None
    failed_at: int | None = None
    cancelled_at: int | None = None


class WebhookEvent(BaseModel):
    """Verified Paymos webhook event envelope."""

    model_config = ConfigDict(extra="allow")

    event_id: str
    event_type: str
    version: int
    occurred_at: int
    data: dict[str, Any]


# ---------------------------------------------------------------------------
# Strict tool input models (extra="forbid" to reject hallucinated arguments)
# ---------------------------------------------------------------------------


class InvoiceProductInput(BaseModel):
    """Validated checkout line item for ``create_invoice``."""

    model_config = ConfigDict(extra="forbid")

    title: str = Field(..., description="Line item title (1 to 200 characters).")
    quantity: int = Field(..., ge=1, le=_MAX_INT32, description="Positive integer quantity.")
    unit_amount: str = Field(
        ...,
        description="Non-negative unit price as an exact decimal string (e.g. '24.50').",
    )
    description: str | None = Field(
        default=None,
        description="Optional plain-text line item description (up to 2000 characters).",
    )

    @field_validator("title")
    @classmethod
    def _validate_title(cls, value: str) -> str:
        if "\x00" in value or not value.strip():
            raise ValueError("products[].title must be a non-empty string without NUL bytes.")
        if len(value) > _MAX_PRODUCT_TITLE_CHARS:
            raise ValueError(f"products[].title must be at most {_MAX_PRODUCT_TITLE_CHARS} characters.")
        return value.strip()

    @field_validator("unit_amount")
    @classmethod
    def _validate_unit_amount(cls, value: str) -> str:
        if not is_valid_non_negative_decimal_amount(value):
            raise ValueError(
                "products[].unit_amount must be a non-negative decimal string without leading or trailing "
                "whitespace (1..20 integer digits, 0..18 fractional digits)."
            )
        return value

    @field_validator("description")
    @classmethod
    def _validate_description(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if "\x00" in value:
            raise ValueError("products[].description must not contain NUL bytes.")
        if len(value) > _MAX_PRODUCT_DESCRIPTION_CHARS:
            raise ValueError(
                f"products[].description must be at most {_MAX_PRODUCT_DESCRIPTION_CHARS} characters."
            )
        return value


class CreateInvoiceInput(BaseModel):
    """Strict input validation for ``POST /v1/invoices``."""

    model_config = ConfigDict(extra="forbid")

    amount: str = Field(..., description="Strictly positive decimal amount string (e.g. '49.00').")
    currency: str = Field(
        ...,
        description=(
            "Invoice currency: one of the 4 stablecoins (USDT, USDC, USD1, DAI), "
            "1 gold-backed asset (XAUT), or 45 supported fiat currencies (e.g. USD, EUR)."
        ),
    )
    external_order_id: str = Field(
        ...,
        description=(
            "Unique merchant order ID (1 to 128 UTF-16 code units, must not start with 'wgt_'). "
            "Provides idempotency per project."
        ),
    )
    project_id: str | None = Field(
        default=None,
        description="Paymos project ID (e.g. 'prj_...'). Uses the capability default if omitted.",
    )
    network: str | None = Field(
        default=None,
        description=(
            "Optional deposit network rail for crypto-priced invoices (13 deposit networks: "
            "TRC20/TRON, ERC20/ETH, BEP20/BSC, POLYGON, ARBITRUM, OPTIMISM, BASE, AVAX/AVALANCHE, "
            "SOL/SOLANA, TON, NEAR, SUI, PLASMA). Omit for fiat-priced invoices."
        ),
    )
    customer_fee_percent: int | None = Field(
        default=None,
        ge=0,
        le=100,
        description="Optional percentage (0-100) of the Paymos processing fee passed to the payer.",
    )
    client_id: str | None = Field(
        default=None,
        description="Optional merchant customer identifier (up to 200 UTF-16 code units).",
    )
    products: list[InvoiceProductInput] | None = Field(
        default=None,
        min_length=1,
        max_length=50,
        description="Optional checkout line items (1 to 50 items).",
    )

    @field_validator("amount")
    @classmethod
    def _validate_amount(cls, value: str) -> str:
        if not is_valid_positive_decimal_amount(value):
            raise ValueError(
                "amount must be a strictly positive decimal string without leading or trailing "
                "whitespace (1..20 integer digits, 0..18 fractional digits, e.g. '49.00')."
            )
        return value

    @field_validator("currency")
    @classmethod
    def _validate_currency(cls, value: str) -> str:
        _validate_no_control_chars(value, "currency")
        cleaned = value.strip().upper()
        if cleaned not in SUPPORTED_CURRENCY_SET:
            raise ValueError(
                f"Unsupported currency '{cleaned}'. Must be one of the 4 stablecoins "
                "(USDT, USDC, USD1, DAI), 1 gold-backed asset (XAUT), or 45 supported fiat currencies."
            )
        return cleaned

    @field_validator("external_order_id")
    @classmethod
    def _validate_external_order_id(cls, value: str) -> str:
        _validate_no_control_chars(value, "external_order_id")
        cleaned = value.strip()
        if not cleaned or utf16_len(cleaned) > _MAX_INVOICE_EXTERNAL_ORDER_ID_UTF16:
            raise ValueError(
                f"external_order_id must be 1 to {_MAX_INVOICE_EXTERNAL_ORDER_ID_UTF16} UTF-16 code units."
            )
        if cleaned.startswith("wgt_"):
            raise ValueError("external_order_id must not start with the reserved prefix 'wgt_'.")
        return cleaned

    @field_validator("project_id")
    @classmethod
    def _validate_project_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        _validate_no_control_chars(value, "project_id")
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("project_id must be a non-empty string when provided.")
        return cleaned

    @field_validator("client_id")
    @classmethod
    def _validate_client_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        _validate_no_control_chars(value, "client_id")
        if utf16_len(value) > _MAX_CLIENT_ID_UTF16:
            raise ValueError(f"client_id must be at most {_MAX_CLIENT_ID_UTF16} UTF-16 code units.")
        cleaned = value.strip()
        return cleaned if cleaned else None

    @model_validator(mode="after")
    def _validate_network_with_currency(self) -> CreateInvoiceInput:
        if self.network is not None:
            _validate_no_control_chars(self.network, "network")
            if self.currency not in CRYPTO_ASSET_SET:
                raise ValueError(
                    "network cannot be set for fiat-priced invoices; omit network for fiat currencies."
                )
            self.network = normalize_deposit_network(self.network)
        return self


class GetInvoiceInput(BaseModel):
    """Strict input validation for ``GET /v1/invoices/{id}``."""

    model_config = ConfigDict(extra="forbid")

    invoice_id: str = Field(..., description="Paymos invoice ID (e.g. 'inv_...').")

    @field_validator("invoice_id")
    @classmethod
    def _validate_invoice_id(cls, value: str) -> str:
        return _validate_safe_path_id(value, "invoice_id")


class ListInvoicesInput(BaseModel):
    """Strict input validation for ``GET /v1/invoices``."""

    model_config = ConfigDict(extra="forbid")

    project_id: str | None = Field(default=None, description="Optional Paymos project ID filter.")
    limit: int | None = Field(default=None, ge=1, le=100, description="Page size (1 to 100).")
    cursor: str | None = Field(default=None, description="Pagination cursor from a previous page.")
    status: str | list[str] | None = Field(
        default=None,
        description="Optional invoice status or list of statuses to filter by.",
    )
    external_order_id: str | None = Field(default=None, description="Optional external order ID filter.")
    created_from: int | None = Field(
        default=None,
        ge=0,
        description="Optional lower bound creation Unix timestamp in seconds.",
    )
    created_to: int | None = Field(
        default=None,
        ge=0,
        description="Optional upper bound creation Unix timestamp in seconds.",
    )

    @field_validator("project_id", "cursor", "external_order_id")
    @classmethod
    def _validate_opt_str(cls, value: str | None, info: Any) -> str | None:
        if value is None:
            return None
        _validate_no_control_chars(value, info.field_name)
        cleaned = value.strip()
        if not cleaned:
            raise ValueError(f"{info.field_name} cannot be empty when provided.")
        return cleaned

    @field_validator("status")
    @classmethod
    def _validate_status(cls, value: str | list[str] | None) -> str | list[str] | None:
        if value is None:
            return None
        raw_list = [value] if isinstance(value, str) else list(value)
        if not raw_list:
            raise ValueError("status filter cannot be empty.")
        cleaned: list[str] = []
        seen: set[str] = set()
        for item in raw_list:
            _validate_no_control_chars(item, "status")
            s = item.strip()
            if s not in INVOICE_STATUS_SET:
                raise ValueError(f"Unsupported invoice status '{s}'.")
            if s in seen:
                raise ValueError(f"Duplicate invoice status filter '{s}'.")
            seen.add(s)
            cleaned.append(s)
        return cleaned[0] if len(cleaned) == 1 else cleaned


class CancelInvoiceInput(BaseModel):
    """Strict input validation for ``POST /v1/invoices/{id}/cancel``."""

    model_config = ConfigDict(extra="forbid")

    invoice_id: str = Field(..., description="Paymos invoice ID to cancel.")
    reason: str = Field(..., description="Mandatory cancellation reason (1 to 500 UTF-16 code units).")

    @field_validator("invoice_id")
    @classmethod
    def _validate_invoice_id(cls, value: str) -> str:
        return _validate_safe_path_id(value, "invoice_id")

    @field_validator("reason")
    @classmethod
    def _validate_reason(cls, value: str) -> str:
        return _validate_cancel_reason(value)


class CreateRefundInput(BaseModel):
    """Strict input validation for ``POST /v1/refunds``."""

    model_config = ConfigDict(extra="forbid")

    invoice_id: str = Field(..., description="Paymos invoice ID to refund.")
    mode: Literal["full", "overpayment"] = Field(
        ...,
        description="Server-calculated refund mode: 'full' or 'overpayment'.",
    )
    external_order_id: str = Field(
        ...,
        description="Idempotent merchant refund identifier (1 to 200 UTF-16 code units).",
    )

    @field_validator("invoice_id")
    @classmethod
    def _validate_invoice_id(cls, value: str) -> str:
        return _validate_safe_path_id(value, "invoice_id")

    @field_validator("external_order_id")
    @classmethod
    def _validate_external_order_id(cls, value: str) -> str:
        _validate_no_control_chars(value, "external_order_id")
        cleaned = value.strip()
        if not cleaned or utf16_len(cleaned) > _MAX_WITHDRAWAL_EXTERNAL_ORDER_ID_UTF16:
            raise ValueError(
                f"external_order_id must be 1 to {_MAX_WITHDRAWAL_EXTERNAL_ORDER_ID_UTF16} UTF-16 code units."
            )
        return cleaned


class ListPaymentChannelsInput(BaseModel):
    """Strict input validation for ``GET /v1/payment-channels``."""

    model_config = ConfigDict(extra="forbid")

    project_id: str | None = Field(default=None, description="Optional Paymos project ID filter.")
    limit: int | None = Field(default=None, ge=1, le=100, description="Page size (1 to 100).")
    cursor: str | None = Field(default=None, description="Pagination cursor from a previous page.")
    status: str | list[str] | None = Field(
        default=None,
        description="Optional payment channel status or list of statuses ('active', 'blocked', 'provisioning').",
    )
    external_id: str | None = Field(default=None, description="Optional customer external ID filter.")

    @field_validator("project_id", "cursor", "external_id")
    @classmethod
    def _validate_opt_str(cls, value: str | None, info: Any) -> str | None:
        if value is None:
            return None
        _validate_no_control_chars(value, info.field_name)
        cleaned = value.strip()
        if not cleaned:
            raise ValueError(f"{info.field_name} cannot be empty when provided.")
        return cleaned

    @field_validator("status")
    @classmethod
    def _validate_status(cls, value: str | list[str] | None) -> str | list[str] | None:
        if value is None:
            return None
        raw_list = [value] if isinstance(value, str) else list(value)
        if not raw_list:
            raise ValueError("status filter cannot be empty.")
        cleaned: list[str] = []
        seen: set[str] = set()
        for item in raw_list:
            _validate_no_control_chars(item, "status")
            s = item.strip()
            if s not in PAYMENT_CHANNEL_STATUS_SET:
                raise ValueError(f"Unsupported payment channel status '{s}'.")
            if s in seen:
                raise ValueError(f"Duplicate payment channel status filter '{s}'.")
            seen.add(s)
            cleaned.append(s)
        return cleaned[0] if len(cleaned) == 1 else cleaned


class CreateWithdrawalInput(BaseModel):
    """Strict input validation for ``POST /v1/withdrawals`` (Payout key ``rk_*`` only)."""

    model_config = ConfigDict(extra="forbid")

    destination_address: str = Field(..., description="Recipient blockchain wallet address.")
    network: str = Field(
        ...,
        description=(
            "Withdrawal network rail (11 supported withdrawal networks: TRC20/TRON, ERC20/ETH, "
            "BEP20/BSC, POLYGON, ARBITRUM, OPTIMISM, BASE, AVAX/AVALANCHE, SOL/SOLANA, TON, PLASMA). "
            "NEAR and SUI are deposit-only."
        ),
    )
    currency: str = Field(
        ...,
        description="Asset symbol to withdraw: USDT, USDC, USD1, DAI (stablecoins) or XAUT (gold-backed asset).",
    )
    amount: str = Field(..., description="Strictly positive withdrawal amount as a decimal string (e.g. '50.00').")
    external_order_id: str = Field(
        ...,
        description="Idempotent merchant payout identifier (1 to 200 UTF-16 code units).",
    )

    @field_validator("destination_address")
    @classmethod
    def _validate_destination_address(cls, value: str) -> str:
        _validate_no_control_chars(value, "destination_address")
        cleaned = value.strip()
        if not cleaned or any(ch.isspace() for ch in cleaned):
            raise ValueError("destination_address must be a non-empty address without whitespace.")
        return cleaned

    @field_validator("network")
    @classmethod
    def _validate_network(cls, value: str) -> str:
        _validate_no_control_chars(value, "network")
        return normalize_withdrawal_network(value)

    @field_validator("currency")
    @classmethod
    def _validate_currency(cls, value: str) -> str:
        _validate_no_control_chars(value, "currency")
        cleaned = value.strip().upper()
        if cleaned not in CRYPTO_ASSET_SET:
            raise ValueError(
                f"Unsupported withdrawal asset '{cleaned}'. Must be one of the 4 stablecoins "
                "(USDT, USDC, USD1, DAI) or 1 gold-backed asset (XAUT)."
            )
        return cleaned

    @field_validator("amount")
    @classmethod
    def _validate_amount(cls, value: str) -> str:
        if not is_valid_positive_decimal_amount(value):
            raise ValueError(
                "amount must be a strictly positive decimal string without leading or trailing "
                "whitespace (1..20 integer digits, 0..18 fractional digits, e.g. '50.00')."
            )
        return value

    @field_validator("external_order_id")
    @classmethod
    def _validate_external_order_id(cls, value: str) -> str:
        _validate_no_control_chars(value, "external_order_id")
        cleaned = value.strip()
        if not cleaned or utf16_len(cleaned) > _MAX_WITHDRAWAL_EXTERNAL_ORDER_ID_UTF16:
            raise ValueError(
                f"external_order_id must be 1 to {_MAX_WITHDRAWAL_EXTERNAL_ORDER_ID_UTF16} UTF-16 code units."
            )
        return cleaned


class GetWithdrawalInput(BaseModel):
    """Strict input validation for ``GET /v1/withdrawals/{id}``."""

    model_config = ConfigDict(extra="forbid")

    withdrawal_id: str = Field(..., description="Paymos withdrawal ID (e.g. 'wdr_...').")

    @field_validator("withdrawal_id")
    @classmethod
    def _validate_withdrawal_id(cls, value: str) -> str:
        return _validate_safe_path_id(value, "withdrawal_id")


class CancelWithdrawalInput(BaseModel):
    """Strict input validation for ``POST /v1/withdrawals/{id}/cancel``."""

    model_config = ConfigDict(extra="forbid")

    withdrawal_id: str = Field(..., description="Paymos withdrawal ID to cancel.")
    reason: str = Field(..., description="Mandatory cancellation reason (1 to 500 UTF-16 code units).")

    @field_validator("withdrawal_id")
    @classmethod
    def _validate_withdrawal_id(cls, value: str) -> str:
        return _validate_safe_path_id(value, "withdrawal_id")

    @field_validator("reason")
    @classmethod
    def _validate_reason(cls, value: str) -> str:
        return _validate_cancel_reason(value)
