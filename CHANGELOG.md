# Changelog

All notable changes to `paymos-pydantic-ai` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-09

### Added

- `PaymosCapability(AbstractCapability)` integrating `get_toolset()` and `get_instructions()`, plus `PaymosCapability.from_env()` reading `PAYMOS_API_KEY`, `PAYMOS_API_SECRET`, optional `PAYMOS_PROJECT_ID`, and opt-in `PAYMOS_PAYOUT_API_KEY` / `PAYMOS_PAYOUT_API_SECRET`.
- `PaymosToolset(FunctionToolset)` and `create_paymos_toolset()` providing:
  - 6 Payment-key (`pk_*`) tools: `create_invoice`, `get_invoice`, `list_invoices`, `cancel_invoice`, `create_refund`, `list_payment_channels`.
  - 4 strictly opt-in Payout-key (`rk_*`) tools (`enable_payout_tools=False` by default, optional `require_payout_approval=True`): `get_balances`, `create_withdrawal`, `get_withdrawal`, `cancel_withdrawal`.
- `AsyncPaymosClient` over `httpx.AsyncClient` with `follow_redirects=False`, `verify=True`, public HTTPS-only anti-SSRF validation, canonical HMAC-SHA256 signing (`Authorization: HMAC-SHA256 <key>:<base64>` + `X-Request-Timestamp`), idempotent-only 5xx/429 retries, RFC 9457 `ProblemDetails` parsing (`PaymosApiError`), and strict `pk_*` vs `rk_*` key scope isolation.
- Strict Pydantic v2 response and tool input models validating all 5 Paymos crypto assets (4 stablecoins `USDT`, `USDC`, `USD1`, `DAI` + 1 gold-backed asset `XAUT`), 45 fiat invoicing currencies, 13 deposit networks, 11 withdrawal networks (rejecting deposit-only `NEAR` and `SUI` on withdrawals), positive decimal amounts, `external_order_id` rules, and UTF-16 cancellation reason limits (1–500 code units).
- `WebhookVerifier` and fail-closed dual-`v1` `X-Webhook-Signature` verification utilities with secret redaction (`redact_secrets`).
- Full conformance test suite pinning all canonical Paymos signing and webhook vectors alongside live Pydantic AI `Agent` integration tests.
