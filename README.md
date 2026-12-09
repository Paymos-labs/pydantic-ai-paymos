# paymos-pydantic-ai

[![PyPI version](https://img.shields.io/badge/version-1.0.0-FF6B35)](https://github.com/Paymos-labs/pydantic-ai-paymos)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)](https://github.com/Paymos-labs/pydantic-ai-paymos)
[![Pydantic AI](https://img.shields.io/badge/pydantic--ai-%3E%3D1.71.0-E92063)](https://ai.pydantic.dev/capabilities/third-party/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](https://github.com/Paymos-labs/pydantic-ai-paymos/blob/main/LICENSE)

Official **Pydantic AI** `AbstractCapability` and `FunctionToolset` for [Paymos](https://paymos.io) — a custodial crypto payment processor for stablecoins and tokenized gold.

Give your Pydantic AI agents typed, least-privilege tools for hosted crypto invoicing, invoice management, server-calculated refunds, permanent payment channels, and strictly opt-in merchant payouts — backed by canonical HMAC-SHA256 request signing, RFC 9457 `ProblemDetails` error handling, dual-`v1` webhook verification, and secret redaction across every error path.

## Why Paymos with Pydantic AI

- **4 stablecoins + 1 gold-backed asset:** Accept **USDT**, **USDC**, **USD1**, **DAI** (4 stablecoins) and **XAUT** (1 gold-backed asset) across **13 mainnet deposit networks** (`TRON`/`TRC20`, `ETH`/`ERC20`, `BSC`/`BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `AVALANCHE`/`AVAX`, `SOLANA`/`SOL`, `TON`, `NEAR`, `SUI`, `PLASMA`) and **11 withdrawal networks** (`NEAR` and `SUI` are deposit-only). Price invoices in any of those 5 crypto assets or **45 fiat currencies**.
- **Unified double-entry merchant ledger:** Balances are held per asset in the Paymos double-entry ledger with no reserves, no rolling reserves, and no settlement holding periods. Custodied balances are never lent out, staked, or used to generate yield.
- **Transparent pricing:** **1.0%** standard incoming processing fee per settled transfer (configurable `0–100%` pass-through via `customer_fee_percent`; **0.3%** Enterprise rate available on request), **0% Paymos withdrawal commission** (disclosed, subsidised network fee only), and **100% of `amount + fee` returned** on failed or cancelled payouts. See [Paymos Pricing](https://paymos.io/pricing).
- **Native Pydantic AI architecture:**
  - `PaymosCapability(AbstractCapability)` plugs directly into `Agent(..., capabilities=[PaymosCapability.from_env()])`, bundling tools (`get_toolset()`) and domain-accurate model instructions (`get_instructions()`), with full support for `.prefix_tools(...)` and `defer_loading=True`.
  - `PaymosToolset(FunctionToolset)` and `create_paymos_toolset()` work directly in `Agent(..., toolsets=[...])` when you want standalone toolset composition.
  - Strict Pydantic v2 input and response models reject invalid currencies, deposit-only payout networks (`NEAR`/`SUI`), non-positive amounts, reserved `wgt_` order IDs, and out-of-range UTF-16 cancellation reasons before hitting the wire.
- **Least-privilege security by default:**
  - Payment tools (`pk_live_*` / `pk_test_*`) and Payout tools (`rk_live_*` / `rk_test_*`) are strictly isolated by key scope.
  - Payout tools (`get_balances`, `create_withdrawal`, `get_withdrawal`, `cancel_withdrawal`) are **disabled by default** (`enable_payout_tools=False`) and optionally support Pydantic AI human-in-the-loop approval (`require_payout_approval=True`).
  - Single canonical API origin `https://api.paymos.io` for both Sandbox (`*_test_*`) and Production (`*_live_*`), `follow_redirects=False`, `verify=True`, strict public HTTPS anti-SSRF validation, canonical HMAC-SHA256 signing (`Authorization: HMAC-SHA256 <api_key_id>:<base64_signature>` + `X-Request-Timestamp`), and automatic secret redaction in every tool return and exception.
- **Compliance & self-serve onboarding:** Automated AML/KYT screening runs on incoming deposits and outgoing withdrawals in Production (Sandbox is not screened). Onboarding is self-serve with no KYC or KYB documents gating sign-up or Production access. Withdrawal address whitelisting is off by default (opt-in by the merchant Owner; live API payouts require an IP allowlist on the Payout key while the whitelist is off).

## Installation

```bash
pip install paymos-pydantic-ai
```

Requires **Python 3.10+**, **`pydantic-ai-slim>=1.71.0`**, **`httpx>=0.27.0`**, and **`pydantic>=2.7.0`**.

## Quickstart

### 1. Attach `PaymosCapability` to a Pydantic AI `Agent`

Export your Paymos Payment API credentials (Sandbox `pk_test_*` or Production `pk_live_*`):

```bash
export PAYMOS_API_KEY="pk_test_..."
export PAYMOS_API_SECRET="sk_test_..."
export PAYMOS_PROJECT_ID="prj_..."
```

Pass `PaymosCapability.from_env()` straight into `Agent(..., capabilities=[...])`:

```python
import asyncio
from pydantic_ai import Agent
from paymos_pydantic_ai import PaymosCapability


async def main() -> None:
    async with PaymosCapability.from_env() as paymos:
        agent = Agent(
            "openai:gpt-4o-mini",
            capabilities=[paymos],
        )
        result = await agent.run(
            "Create a 49.00 USD Paymos invoice for order 'order-2026-001' "
            "and return the checkout payment_url."
        )
        print(result.output)


asyncio.run(main())
```

### 2. Opt-In Payout Tools (`rk_*`) with Optional Human-in-the-Loop Approval

Payout tools are **disabled by default**. To enable `get_balances`, `create_withdrawal`, `get_withdrawal`, and `cancel_withdrawal`, explicitly pass `enable_payout_tools=True` together with a dedicated Payout API key (`rk_live_*` or `rk_test_*`):

```bash
export PAYMOS_PAYOUT_API_KEY="rk_test_..."
export PAYMOS_PAYOUT_API_SECRET="sk_test_..."
```

```python
from pydantic_ai import Agent
from paymos_pydantic_ai import PaymosCapability

paymos = PaymosCapability.from_env(
    enable_payout_tools=True,
    require_payout_approval=True,  # Require HITL approval for create_withdrawal & cancel_withdrawal
)

treasury_agent = Agent(
    "openai:gpt-4o-mini",
    capabilities=[paymos],
)
```

> **Security note:** Keep `rk_*` Payout keys strictly isolated from `pk_*` Payment keys, and configure an IP allowlist on live Payout keys in Production.

### 3. Standalone `PaymosToolset` (`FunctionToolset`)

If you prefer registering tools directly on `Agent(..., toolsets=[...])`:

```python
from pydantic_ai import Agent
from paymos_pydantic_ai import create_paymos_toolset

toolset = create_paymos_toolset(
    api_key="pk_test_...",
    api_secret="sk_test_...",
    project_id="prj_...",
    tool_prefix="paymos",  # Optional: exposes paymos_create_invoice, paymos_get_invoice, ...
)

agent = Agent("openai:gpt-4o-mini", toolsets=[toolset])
```

### 4. Dual-`v1` Webhook Verification (`WebhookVerifier`)

Verify incoming Paymos `X-Webhook-Signature` (`t=<unix>,v1=<hex>[,v1=<hex>]`) headers fail-closed over the exact raw request bytes:

```python
from paymos_pydantic_ai import WebhookVerifier

verifier = WebhookVerifier(secret="whsec_...", tolerance_seconds=300)
event = verifier.construct_event(
    raw_body=raw_request_bytes,
    signature_header=request.headers["X-Webhook-Signature"],
)
print(event["event_type"], event["event_id"])
```

## Available Tools

| Tool | Endpoint | Key Scope | Default | Description |
| --- | --- | --- | --- | --- |
| `create_invoice` | `POST /v1/invoices` | Payment (`pk_*`) | Enabled | Create a hosted checkout invoice in crypto or 45 fiat currencies |
| `get_invoice` | `GET /v1/invoices/{id}` | Payment (`pk_*`) | Enabled | Retrieve invoice status, payment details, and `payment_url` |
| `list_invoices` | `GET /v1/invoices` | Payment (`pk_*`) | Enabled | Cursor-paginated invoice listing with status/project/date filters |
| `cancel_invoice` | `POST /v1/invoices/{id}/cancel` | Payment (`pk_*`) | Enabled | Cancel an invoice with a mandatory reason (1–500 UTF-16 code units) |
| `create_refund` | `POST /v1/refunds` | Payment (`pk_*`) | Enabled | Create a server-calculated `full` or `overpayment` invoice refund |
| `list_payment_channels` | `GET /v1/payment-channels` | Payment (`pk_*`) | Enabled | List permanent multi-network customer deposit channels |
| `get_balances` | `GET /v1/balances` | Payout (`rk_*`) | Opt-in | Read unified available merchant balances per asset |
| `create_withdrawal` | `POST /v1/withdrawals` | Payout (`rk_*`) | Opt-in | Create a single-recipient withdrawal on 11 payout networks (never `NEAR`/`SUI`) |
| `get_withdrawal` | `GET /v1/withdrawals/{id}` | Payout (`rk_*`) | Opt-in | Retrieve withdrawal status, fee, and transaction hash |
| `cancel_withdrawal` | `POST /v1/withdrawals/{id}/cancel` | Payout (`rk_*`) | Opt-in | Cancel a withdrawal with a mandatory reason (1–500 UTF-16 code units) |

## Runnable Example

Run the self-contained offline demo (uses `httpx.MockTransport` and Pydantic AI's real `Agent`, no live keys required):

```bash
python examples/agent_demo.py
```

## Documentation & Links

- [Paymos Homepage](https://paymos.io)
- [Paymos API Overview](https://paymos.io/docs/overview)
- [Paymos Server SDKs](https://paymos.io/docs/server-sdks)
- [Paymos Webhooks Guide](https://paymos.io/docs/webhooks)
- [Paymos Error Codes](https://paymos.io/docs/errors/codes)
- [Paymos Pricing](https://paymos.io/pricing)

## License

MIT — see [LICENSE](https://github.com/Paymos-labs/pydantic-ai-paymos/blob/main/LICENSE).
