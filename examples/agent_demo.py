"""Offline end-to-end demo of PaymosCapability with a real Pydantic AI Agent.

Uses ``httpx.MockTransport`` and Pydantic AI's ``FunctionModel`` so you can run the
entire capability, canonical HMAC-SHA256 signing, tool execution, and webhook
verification flow locally without live Paymos or LLM credentials:

    python examples/agent_demo.py
"""

from __future__ import annotations

import asyncio
import json

import httpx
from pydantic_ai import Agent
from pydantic_ai.messages import ModelMessage, ModelResponse, TextPart, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel

from paymos_pydantic_ai import (
    PaymosCapability,
    WebhookVerifier,
    build_webhook_signature_header,
)


def _mock_paymos_handler(request: httpx.Request) -> httpx.Response:
    assert request.headers["Authorization"].startswith("HMAC-SHA256 ")
    assert "X-Request-Timestamp" in request.headers

    if request.method == "POST" and request.url.path == "/v1/invoices":
        body = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            201,
            json={
                "invoice_id": "inv_demo_001",
                "project_id": body["project_id"],
                "status": "awaiting_client",
                "is_final": False,
                "is_test": True,
                "payment_url": "https://pay.paymos.io/i/inv_demo_001",
                "order": {
                    "external_id": body["external_order_id"],
                    "amount": body["amount"],
                    "currency": body["currency"],
                },
                "created_at": 1700000000,
                "updated_at": 1700000000,
            },
        )

    if request.method == "GET" and request.url.path == "/v1/balances":
        return httpx.Response(
            200,
            json=[
                {"currency": "USDT", "available": "1250.50"},
                {"currency": "USDC", "available": "400.00"},
                {"currency": "XAUT", "available": "0.25"},
            ],
        )

    return httpx.Response(
        404,
        json={
            "type": "about:blank",
            "title": "Not Found",
            "status": 404,
            "detail": "Resource not found.",
            "code": "not_found",
        },
    )


def _demo_model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
    # Step 1: Call create_invoice and get_balances tools
    if len(messages) == 1:
        return ModelResponse(
            parts=[
                ToolCallPart(
                    tool_name="create_invoice",
                    args={
                        "amount": "49.00",
                        "currency": "USD",
                        "external_order_id": "demo-order-001",
                    },
                    tool_call_id="call_invoice_1",
                ),
                ToolCallPart(
                    tool_name="get_balances",
                    args={},
                    tool_call_id="call_balances_1",
                ),
            ]
        )

    # Step 2: Summarize tool results
    return ModelResponse(
        parts=[
            TextPart(
                content=(
                    "Created Paymos invoice inv_demo_001 (https://pay.paymos.io/i/inv_demo_001) "
                    "and retrieved available balances across USDT, USDC, and XAUT."
                )
            )
        ]
    )


async def main() -> None:
    transport = httpx.MockTransport(_mock_paymos_handler)

    async with PaymosCapability(
        api_key="pk_test_demo_payment_key",
        api_secret="sk_test_demo_payment_secret",
        project_id="prj_demo_01",
        payout_api_key="rk_test_demo_payout_key",
        payout_api_secret="sk_test_demo_payout_secret",
        enable_payout_tools=True,
        transport=transport,
    ) as paymos:
        agent = Agent(
            FunctionModel(_demo_model),
            capabilities=[paymos],
        )
        result = await agent.run("Create a $49 USD invoice for demo-order-001 and check balances.")
        print("Agent output:", result.output)

    # Demonstrate dual-v1 webhook verification
    raw_body = (
        '{"event_id":"evt_demo_1","event_type":"invoice.paid","version":1,'
        '"occurred_at":1700000000,"data":{"invoice_id":"inv_demo_001","status":"paid"}}'
    ).encode("utf-8")
    header = build_webhook_signature_header(
        "whsec_demo_old",
        1700000000,
        raw_body,
        secondary_secret="whsec_demo_active",
    )
    verifier = WebhookVerifier("whsec_demo_active", tolerance_seconds=300)
    event = verifier.construct_event(raw_body, header, now_seconds=1700000000)
    print("Verified webhook:", event["event_type"], event["event_id"])


if __name__ == "__main__":
    asyncio.run(main())
