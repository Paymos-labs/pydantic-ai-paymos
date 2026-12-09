"""Canonical Paymos Merchant API constants for paymos-pydantic-ai."""

from __future__ import annotations

from ._version import __version__

VERSION: str = __version__
DEFAULT_BASE_URL: str = "https://api.paymos.io"
USER_AGENT: str = f"paymos-pydantic-ai/{__version__}"

TIMESTAMP_HEADER: str = "X-Request-Timestamp"
WEBHOOK_SIGNATURE_HEADER: str = "X-Webhook-Signature"

DEFAULT_TIMEOUT_SECONDS: float = 30.0
DEFAULT_MAX_RETRIES: int = 2
DEFAULT_BASE_DELAY_SECONDS: float = 0.150
MAX_RETRY_DELAY_SECONDS: float = 30.0
MAX_RESPONSE_BYTES: int = 10 * 1024 * 1024  # 10 MiB

DEFAULT_WEBHOOK_TOLERANCE_SECONDS: int = 300
MIN_WEBHOOK_TOLERANCE_SECONDS: int = 0
MAX_WEBHOOK_TOLERANCE_SECONDS: int = 86_400
MAX_UNIX_TIMESTAMP: int = 999_999_999_999

REDACTED: str = "[REDACTED]"

# 4 accepted stablecoins. XAUT is a gold-backed asset and listed separately.
STABLECOINS: tuple[str, ...] = (
    "USDT",
    "USDC",
    "USD1",
    "DAI",
)

# 1 accepted gold-backed asset (not a stablecoin).
GOLD_BACKED_ASSETS: tuple[str, ...] = ("XAUT",)

# All 5 accepted Paymos crypto assets (4 stablecoins + 1 gold-backed asset).
CRYPTO_ASSETS: tuple[str, ...] = STABLECOINS + GOLD_BACKED_ASSETS

# Canonical Merchant API rail codes for all 13 mainnet deposit networks.
DEPOSIT_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "AVAX",
    "SOL",
    "TON",
    "NEAR",
    "SUI",
    "PLASMA",
)

# Canonical chain display names corresponding to the 13 deposit networks.
DEPOSIT_NETWORK_NAMES: tuple[str, ...] = (
    "TRON",
    "ETH",
    "BSC",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "AVALANCHE",
    "SOLANA",
    "TON",
    "NEAR",
    "SUI",
    "PLASMA",
)

# Canonical Merchant API rail codes for all 11 mainnet withdrawal networks.
# NEAR and SUI are deposit-only.
WITHDRAWAL_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "AVAX",
    "SOL",
    "TON",
    "PLASMA",
)

# Canonical chain display names corresponding to the 11 withdrawal networks.
WITHDRAWAL_NETWORK_NAMES: tuple[str, ...] = (
    "TRON",
    "ETH",
    "BSC",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "AVALANCHE",
    "SOLANA",
    "TON",
    "PLASMA",
)

DEPOSIT_ONLY_NETWORKS: tuple[str, ...] = ("NEAR", "SUI")

# Alias map matching Paymos Merchant API Network.FromCode() resolution.
NETWORK_ALIASES: dict[str, str] = {
    "TRON": "TRC20",
    "TRC20": "TRC20",
    "ETH": "ERC20",
    "ERC20": "ERC20",
    "BSC": "BEP20",
    "BEP20": "BEP20",
    "POLYGON": "POLYGON",
    "MATIC": "POLYGON",
    "ARBITRUM": "ARBITRUM",
    "ARB": "ARBITRUM",
    "OPTIMISM": "OPTIMISM",
    "OP": "OPTIMISM",
    "BASE": "BASE",
    "AVALANCHE": "AVAX",
    "AVAX": "AVAX",
    "C-CHAIN": "AVAX",
    "SOLANA": "SOL",
    "SOL": "SOL",
    "TON": "TON",
    "NEAR": "NEAR",
    "SUI": "SUI",
    "PLASMA": "PLASMA",
}

# All 45 canonical Paymos fiat invoicing currencies.
FIAT_CURRENCIES: tuple[str, ...] = (
    # Major (8)
    "USD",
    "EUR",
    "GBP",
    "CHF",
    "CAD",
    "AUD",
    "NZD",
    "JPY",
    # Europe (6)
    "PLN",
    "CZK",
    "DKK",
    "SEK",
    "NOK",
    "HUF",
    # CIS / Eastern Europe (3)
    "RUB",
    "UAH",
    "GEL",
    # Asia (11)
    "CNY",
    "HKD",
    "KRW",
    "INR",
    "IDR",
    "MYR",
    "PHP",
    "THB",
    "VND",
    "PKR",
    "SGD",
    # Americas (4)
    "BRL",
    "MXN",
    "ARS",
    "CLP",
    # Middle East / Africa (5)
    "TRY",
    "AED",
    "ILS",
    "NGN",
    "ZAR",
    # Additional supported fiat currencies (8)
    "BDT",
    "BHD",
    "BMD",
    "KWD",
    "LKR",
    "MMK",
    "SAR",
    "TWD",
)

# All 50 supported invoice pricing currencies (5 crypto assets + 45 fiat currencies).
SUPPORTED_CURRENCIES: tuple[str, ...] = CRYPTO_ASSETS + FIAT_CURRENCIES

INVOICE_STATUSES: tuple[str, ...] = (
    "awaiting_client",
    "awaiting_payment",
    "confirming",
    "underpaid_waiting",
    "paid",
    "paid_over",
    "underpaid",
    "expired",
    "cancelled",
)

WITHDRAWAL_STATUSES: tuple[str, ...] = (
    "created",
    "pending_review",
    "signed",
    "cancelling",
    "completed",
    "failed",
    "cancelled",
)

REFUND_MODES: tuple[str, ...] = ("full", "overpayment")

PAYMENT_CHANNEL_STATUSES: tuple[str, ...] = ("active", "blocked", "provisioning")

CRYPTO_ASSET_SET: frozenset[str] = frozenset(CRYPTO_ASSETS)
STABLECOIN_SET: frozenset[str] = frozenset(STABLECOINS)
DEPOSIT_NETWORK_SET: frozenset[str] = frozenset(DEPOSIT_NETWORKS)
WITHDRAWAL_NETWORK_SET: frozenset[str] = frozenset(WITHDRAWAL_NETWORKS)
DEPOSIT_ONLY_NETWORK_SET: frozenset[str] = frozenset(DEPOSIT_ONLY_NETWORKS)
FIAT_CURRENCY_SET: frozenset[str] = frozenset(FIAT_CURRENCIES)
SUPPORTED_CURRENCY_SET: frozenset[str] = frozenset(SUPPORTED_CURRENCIES)
INVOICE_STATUS_SET: frozenset[str] = frozenset(INVOICE_STATUSES)
WITHDRAWAL_STATUS_SET: frozenset[str] = frozenset(WITHDRAWAL_STATUSES)
REFUND_MODE_SET: frozenset[str] = frozenset(REFUND_MODES)
PAYMENT_CHANNEL_STATUS_SET: frozenset[str] = frozenset(PAYMENT_CHANNEL_STATUSES)


def normalize_deposit_network(network: str) -> str:
    """Resolve a Paymos deposit network name or alias to its canonical API rail code."""
    if not isinstance(network, str) or not network.strip():
        raise ValueError("Deposit network must be a non-empty string.")
    key = network.strip().upper()
    canonical = NETWORK_ALIASES.get(key)
    if canonical is None or canonical not in DEPOSIT_NETWORK_SET:
        raise ValueError(
            f"Unsupported deposit network '{network.strip()}'. "
            "Supported deposit networks (13): TRC20/TRON, ERC20/ETH, BEP20/BSC, POLYGON, "
            "ARBITRUM, OPTIMISM, BASE, AVAX/AVALANCHE, SOL/SOLANA, TON, NEAR, SUI, PLASMA."
        )
    return canonical


def normalize_withdrawal_network(network: str) -> str:
    """Resolve a Paymos withdrawal network name or alias to its canonical API rail code.

    Strictly rejects deposit-only networks (NEAR and SUI).
    """
    if not isinstance(network, str) or not network.strip():
        raise ValueError("Withdrawal network must be a non-empty string.")
    key = network.strip().upper()
    canonical = NETWORK_ALIASES.get(key)
    if canonical in DEPOSIT_ONLY_NETWORK_SET:
        raise ValueError(
            f"Network '{canonical}' is deposit-only on Paymos and cannot be used for withdrawals. "
            "Supported withdrawal networks (11): TRC20/TRON, ERC20/ETH, BEP20/BSC, POLYGON, "
            "ARBITRUM, OPTIMISM, BASE, AVAX/AVALANCHE, SOL/SOLANA, TON, PLASMA."
        )
    if canonical is None or canonical not in WITHDRAWAL_NETWORK_SET:
        raise ValueError(
            f"Unsupported withdrawal network '{network.strip()}'. "
            "Supported withdrawal networks (11): TRC20/TRON, ERC20/ETH, BEP20/BSC, POLYGON, "
            "ARBITRUM, OPTIMISM, BASE, AVAX/AVALANCHE, SOL/SOLANA, TON, PLASMA "
            "(NEAR and SUI are deposit-only)."
        )
    return canonical
