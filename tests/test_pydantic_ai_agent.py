"""Real Pydantic AI Agent, AbstractCapability, and FunctionToolset E2E tests."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from pydantic_ai import Agent
from pydantic_ai.capabilities import AbstractCapability
from pydantic_ai.messages import ModelMessage, ModelResponse, TextPart, ToolCallPart, ToolReturnPart
from pydantic_ai.models.function import AgentInfo, FunctionModel
from pydantic_ai.models.test import TestModel
from pydantic_ai.toolsets import FunctionToolset

from paymos_pydantic_ai import (
    PAYMENT_TOOL_NAMES,
    PAYOUT_TOOL_NAMES,
    AsyncPaymosClient,
    PaymosCapability,
    PaymosConfigurationError,
    PaymosScopeError,
    PaymosToolset,
    create_paymos_toolset,
    sign_request,
)


def _build_full_mock_paymos(
    recorded: list[dict[str, Any]],
    *,
    payment_key: str = "pk_test_agent_pay",
    payment_secret: str = "sk_test_agent_pay_secret",
    payout_key: str = "rk_test_agent_payout",
    payout_secret: str = "sk_test_agent_payout_secret",
) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        body_bytes = request.content
        body_text = body_bytes.decode("utf-8") if body_bytes else ""
        query = f"?{request.url.query.decode('ascii')}" if request.url.query else ""
        ts = request.headers["X-Request-Timestamp"]
        auth = request.headers["Authorization"]

        # Verify canonical HMAC-SHA256 signature on every single wire request!
        if auth.startswith(f"HMAC-SHA256 {payment_key}:"):
            expected = sign_request(payment_key, payment_secret, ts, request.method, request.url.path, query, body_bytes)
            assert auth == expected.authorization
        elif auth.startswith(f"HMAC-SHA256 {payout_key}:"):
            expected = sign_request(payout_key, payout_secret, ts, request.method, request.url.path, query, body_bytes)
            assert auth == expected.authorization
        else:
            raise AssertionError(f"Unexpected Authorization header: {auth}")

        assert request.headers["User-Agent"] == "paymos-pydantic-ai/1.0.0"

        recorded.append(
            {
                "method": request.method,
                "path": request.url.path,
                "query": query,
                "body": json.loads(body_text) if body_text else None,
                "auth_prefix": auth.split(":", 1)[0],
            }
        )

        # Payment endpoints
        if request.method == "POST" and request.url.path == "/v1/invoices":
            payload = json.loads(body_text)
            return httpx.Response(
                201,
                json={
                    "invoice_id": "inv_e2e_1",
                    "project_id": payload["project_id"],
                    "status": "awaiting_client",
                    "is_final": False,
                    "is_test": True,
                    "payment_url": "https://pay.paymos.io/i/inv_e2e_1",
                    "order": {
                        "external_id": payload["external_order_id"],
                        "amount": payload["amount"],
                        "currency": payload["currency"],
                    },
                    "created_at": 1700000000,
                    "updated_at": 1700000000,
                },
            )
        if request.method == "GET" and request.url.path == "/v1/invoices/inv_e2e_1":
            return httpx.Response(
                200,
                json={
                    "invoice_id": "inv_e2e_1",
                    "project_id": "prj_e2e",
                    "status": "paid",
                    "is_final": True,
                    "is_test": True,
                    "payment_url": "https://pay.paymos.io/i/inv_e2e_1",
                    "order": {"external_id": "ord-e2e-1", "amount": "49.00", "currency": "USD"},
                    "created_at": 1700000000,
                    "updated_at": 1700000060,
                },
            )
        if request.method == "GET" and request.url.path == "/v1/invoices":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "invoice_id": "inv_e2e_1",
                            "project_id": "prj_e2e",
                            "external_order_id": "ord-e2e-1",
                            "status": "paid",
                            "is_final": True,
                            "is_test": True,
                            "amount": "49.00",
                            "currency": "USD",
                            "created_at": 1700000000,
                        }
                    ],
                    "next_cursor": None,
                },
            )
        if request.method == "POST" and request.url.path == "/v1/invoices/inv_e2e_1/cancel":
            return httpx.Response(
                200,
                json={
                    "invoice_id": "inv_e2e_1",
                    "project_id": "prj_e2e",
                    "status": "cancelled",
                    "is_final": True,
                    "is_test": True,
                    "payment_url": "https://pay.paymos.io/i/inv_e2e_1",
                    "order": {"external_id": "ord-e2e-1", "amount": "49.00", "currency": "USD"},
                    "created_at": 1700000000,
                    "updated_at": 1700000090,
                },
            )
        if request.method == "POST" and request.url.path == "/v1/refunds":
            payload = json.loads(body_text)
            return httpx.Response(
                201,
                json={
                    "withdrawal_id": "wdr_ref_1",
                    "invoice_id": payload["invoice_id"],
                    "mode": payload["mode"],
                    "external_order_id": payload["external_order_id"],
                    "status": "created",
                    "is_final": False,
                    "is_test": True,
                    "amount": "49.00",
                    "currency": "USDT",
                    "network": "TRC20",
                    "destination_address": "TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7",
                    "first_sender": "TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7",
                    "created_at": 1700000100,
                    "type": "refund",
                    "project_id": "prj_e2e",
                },
            )
        if request.method == "GET" and request.url.path == "/v1/payment-channels":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "id": "pch_1",
                            "project_id": "prj_e2e",
                            "external_id": "cust-42",
                            "status": "active",
                            "is_accepting_payments": True,
                            "is_fully_provisioned": True,
                            "is_test": True,
                            "applied_fee_percent": 1.0,
                            "customer_fee_percent": 0,
                            "networks": [
                                {
                                    "network": "TRC20",
                                    "status": "active",
                                    "address": "TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7",
                                    "tokens": [{"symbol": "USDT", "minimum_deposit": "1.00"}],
                                }
                            ],
                            "created_at": 1700000000,
                            "updated_at": 1700000000,
                        }
                    ],
                    "next_cursor": None,
                },
            )

        # Payout endpoints
        if request.method == "GET" and request.url.path == "/v1/balances":
            return httpx.Response(
                200,
                json=[
                    {"currency": "USDT", "available": "500.00"},
                    {"currency": "XAUT", "available": "0.10"},
                ],
            )
        if request.method == "POST" and request.url.path == "/v1/withdrawals":
            payload = json.loads(body_text)
            return httpx.Response(
                201,
                json={
                    "withdrawal_id": "wdr_e2e_1",
                    "external_order_id": payload["external_order_id"],
                    "status": "created",
                    "is_final": False,
                    "is_test": True,
                    "amount": payload["amount"],
                    "currency": payload["currency"],
                    "network": payload["network"],
                    "destination_address": payload["destination_address"],
                    "created_at": 1700000200,
                },
            )
        if request.method == "GET" and request.url.path == "/v1/withdrawals/wdr_e2e_1":
            return httpx.Response(
                200,
                json={
                    "withdrawal_id": "wdr_e2e_1",
                    "external_order_id": "payout-e2e-1",
                    "status": "completed",
                    "is_final": True,
                    "is_test": True,
                    "amount": "25.00",
                    "fee": "0.10",
                    "currency": "USDT",
                    "network": "TRC20",
                    "destination_address": "TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7",
                    "created_at": 1700000200,
                    "completed_at": 1700000260,
                },
            )
        if request.method == "POST" and request.url.path == "/v1/withdrawals/wdr_e2e_1/cancel":
            return httpx.Response(
                200,
                json={
                    "withdrawal_id": "wdr_e2e_1",
                    "external_order_id": "payout-e2e-1",
                    "status": "cancelled",
                    "is_final": True,
                    "is_test": True,
                    "amount": "25.00",
                    "currency": "USDT",
                    "network": "TRC20",
                    "destination_address": "TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7",
                    "created_at": 1700000200,
                    "cancelled_at": 1700000290,
                },
            )

        return httpx.Response(
            404,
            json={
                "type": "about:blank",
                "title": "Not Found",
                "status": 404,
                "detail": f"Unknown path {request.url.path}",
                "code": "not_found",
            },
        )

    return httpx.MockTransport(handler)


def test_capability_and_toolset_subclasses_and_opt_in_payout_safety() -> None:
    transport = httpx.MockTransport(lambda _r: httpx.Response(200, json={}))

    # Default: ONLY Payment tools enabled even if payout keys are passed while enable_payout_tools=False
    cap = PaymosCapability(
        api_key="pk_test_1",
        api_secret="sk_test_1",
        project_id="prj_1",
        payout_api_key="rk_test_1",
        payout_api_secret="sk_test_payout_1",
        enable_payout_tools=False,
        transport=transport,
    )
    assert isinstance(cap, AbstractCapability)
    assert isinstance(cap.get_toolset(), FunctionToolset)
    assert isinstance(cap.toolset, PaymosToolset)
    assert cap.get_serialization_name() is None
    assert cap.payout_tools_enabled is False
    assert cap.toolset.tool_names == PAYMENT_TOOL_NAMES
    for payout_name in PAYOUT_TOOL_NAMES:
        assert payout_name not in cap.toolset.tools

    # Secrets never appear in repr/str
    for text in (repr(cap), str(cap), repr(cap.toolset), str(cap.toolset)):
        assert "sk_test_1" not in text
        assert "sk_test_payout_1" not in text
        assert "pk_test_1" not in text
        assert "rk_test_1" not in text

    # Instructions reflect product truth
    instructions = cap.get_instructions()
    assert "custodial" in instructions.lower()
    assert "USDT, USDC, USD1, DAI" in instructions
    assert "XAUT" in instructions
    assert "NEAR and SUI are deposit-only" in instructions

    # enable_payout_tools=True without payout credentials fails closed
    with pytest.raises(PaymosConfigurationError):
        PaymosCapability(
            api_key="pk_test_1",
            api_secret="sk_test_1",
            enable_payout_tools=True,
            transport=transport,
        )

    # Wrong key scope in payment or payout slot fails closed
    with pytest.raises(PaymosScopeError):
        PaymosCapability(
            api_key="rk_test_wrong",
            api_secret="sk_test_1",
            transport=transport,
        )
    with pytest.raises(PaymosScopeError):
        PaymosCapability(
            api_key="pk_test_1",
            api_secret="sk_test_1",
            payout_api_key="pk_test_wrong",
            payout_api_secret="sk_test_2",
            enable_payout_tools=True,
            transport=transport,
        )


def test_capability_from_env_and_approval_flags() -> None:
    transport = httpx.MockTransport(lambda _r: httpx.Response(200, json={}))
    env = {
        "PAYMOS_API_KEY": "pk_test_env_key",
        "PAYMOS_API_SECRET": "sk_test_env_secret",
        "PAYMOS_PROJECT_ID": "prj_env",
        "PAYMOS_PAYOUT_API_KEY": "rk_test_env_payout",
        "PAYMOS_PAYOUT_API_SECRET": "sk_test_env_payout_secret",
    }

    # Default from_env() keeps payout tools OFF even when payout env vars exist
    cap_default = PaymosCapability.from_env(env=env, transport=transport)
    assert cap_default.payout_tools_enabled is False
    assert cap_default.toolset.tool_names == PAYMENT_TOOL_NAMES

    # Explicit opt-in enables payout tools + optional HITL approval flag
    cap_payout = PaymosCapability.from_env(
        env=env,
        enable_payout_tools=True,
        require_payout_approval=True,
        transport=transport,
    )
    assert cap_payout.payout_tools_enabled is True
    assert cap_payout.toolset.tool_names == PAYMENT_TOOL_NAMES + PAYOUT_TOOL_NAMES
    assert cap_payout.toolset.tools["create_withdrawal"].requires_approval is True
    assert cap_payout.toolset.tools["cancel_withdrawal"].requires_approval is True
    assert cap_payout.toolset.tools["get_balances"].requires_approval is False
    assert cap_payout.toolset.tools["get_withdrawal"].requires_approval is False

    # Missing PAYMOS_PAYOUT_* when enable_payout_tools=True raises
    with pytest.raises(PaymosConfigurationError, match="PAYMOS_PAYOUT_API_KEY"):
        PaymosCapability.from_env(
            env={"PAYMOS_API_KEY": "pk_test_env_key", "PAYMOS_API_SECRET": "sk_test_env_secret"},
            enable_payout_tools=True,
            transport=transport,
        )


async def test_real_pydantic_ai_agent_with_test_model_and_capability() -> None:
    """E2E test with REAL Pydantic AI Agent(TestModel(...), capabilities=[PaymosCapability(...)])."""
    recorded: list[dict[str, Any]] = []
    transport = _build_full_mock_paymos(recorded)

    async with PaymosCapability(
        api_key="pk_test_agent_pay",
        api_secret="sk_test_agent_pay_secret",
        project_id="prj_e2e",
        transport=transport,
        clock=lambda: 1700000000.0,
    ) as paymos:
        agent = Agent(
            TestModel(call_tools=["list_payment_channels", "create_invoice"]),
            capabilities=[paymos],
        )
        result = await agent.run("Inspect payment channels and test creating an invoice.")
        assert result.output is not None

        # Verify instructions were actually sent in the model request
        messages = result.all_messages()
        first_req = messages[0]
        assert first_req.instructions is not None
        assert "Paymos" in first_req.instructions
        assert "XAUT" in first_req.instructions

        # Verify tool returns are structured dicts and never crash on synthetic TestModel inputs
        tool_returns = [
            part
            for msg in messages
            for part in getattr(msg, "parts", [])
            if isinstance(part, ToolReturnPart)
        ]
        assert {part.tool_name for part in tool_returns} == {"list_payment_channels", "create_invoice"}
        for part in tool_returns:
            assert isinstance(part.content, dict)
            assert "ok" in part.content
            assert "sk_test_agent_pay_secret" not in json.dumps(part.content)

        # Multi-run reuse on the same Agent + PaymosCapability works cleanly
        result2 = await agent.run("Second run check.")
        assert result2.output is not None


async def test_real_pydantic_ai_agent_executes_all_10_tools_e2e() -> None:
    """Drive all 6 Payment + 4 opt-in Payout tools through a real Pydantic AI Agent."""
    recorded: list[dict[str, Any]] = []
    transport = _build_full_mock_paymos(recorded)

    def scripted_model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        if len(messages) == 1:
            # Verify all 10 tool schemas were registered on the real Agent
            registered_names = {t.name for t in info.function_tools}
            assert registered_names == set(PAYMENT_TOOL_NAMES + PAYOUT_TOOL_NAMES)
            return ModelResponse(
                parts=[
                    ToolCallPart(
                        "create_invoice",
                        {
                            "amount": "49.00",
                            "currency": "USD",
                            "external_order_id": "ord-e2e-1",
                        },
                        tool_call_id="c1",
                    ),
                    ToolCallPart("get_invoice", {"invoice_id": "inv_e2e_1"}, tool_call_id="c2"),
                    ToolCallPart(
                        "list_invoices",
                        {"project_id": "prj_e2e", "limit": 20, "status": ["paid_over", "paid"]},
                        tool_call_id="c3",
                    ),
                    ToolCallPart(
                        "cancel_invoice",
                        {"invoice_id": "inv_e2e_1", "reason": "Customer requested cancellation"},
                        tool_call_id="c4",
                    ),
                    ToolCallPart(
                        "create_refund",
                        {"invoice_id": "inv_e2e_1", "mode": "overpayment", "external_order_id": "ref-e2e-1"},
                        tool_call_id="c5",
                    ),
                    ToolCallPart(
                        "list_payment_channels",
                        {"project_id": "prj_e2e", "limit": 10, "status": ["active"]},
                        tool_call_id="c6",
                    ),
                    ToolCallPart("get_balances", {}, tool_call_id="c7"),
                    ToolCallPart(
                        "create_withdrawal",
                        {
                            "destination_address": "TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7",
                            "network": "TRON",  # Alias normalized to TRC20 on wire
                            "currency": "USDT",
                            "amount": "25.00",
                            "external_order_id": "payout-e2e-1",
                        },
                        tool_call_id="c8",
                    ),
                    ToolCallPart("get_withdrawal", {"withdrawal_id": "wdr_e2e_1"}, tool_call_id="c9"),
                    ToolCallPart(
                        "cancel_withdrawal",
                        {"withdrawal_id": "wdr_e2e_1", "reason": "Duplicate payout request"},
                        tool_call_id="c10",
                    ),
                ]
            )
        return ModelResponse(parts=[TextPart("All 10 Paymos tools executed successfully.")])

    async with PaymosCapability(
        api_key="pk_test_agent_pay",
        api_secret="sk_test_agent_pay_secret",
        project_id="prj_e2e",
        payout_api_key="rk_test_agent_payout",
        payout_api_secret="sk_test_agent_payout_secret",
        enable_payout_tools=True,
        transport=transport,
        clock=lambda: 1700000000.0,
    ) as paymos:
        agent = Agent(FunctionModel(scripted_model), capabilities=[paymos])
        result = await agent.run("Execute full Paymos payment and payout workflow.")

    assert result.output == "All 10 Paymos tools executed successfully."
    assert len(recorded) == 10

    # Verify tool returns all succeeded with ok=True
    returns_by_name = {
        part.tool_name: part.content
        for msg in result.all_messages()
        for part in getattr(msg, "parts", [])
        if isinstance(part, ToolReturnPart)
    }
    assert set(returns_by_name.keys()) == set(PAYMENT_TOOL_NAMES + PAYOUT_TOOL_NAMES)
    for name, content in returns_by_name.items():
        assert content["ok"] is True, f"Tool {name} failed: {content}"

    # Verify TRON alias was normalized to canonical TRC20 on the wire
    withdrawal_req = next(r for r in recorded if r["method"] == "POST" and r["path"] == "/v1/withdrawals")
    assert withdrawal_req["body"]["network"] == "TRC20"
    assert withdrawal_req["auth_prefix"] == "HMAC-SHA256 rk_test_agent_payout"

    # Verify list_invoices canonical query sorting
    list_inv_req = next(r for r in recorded if r["method"] == "GET" and r["path"] == "/v1/invoices")
    assert list_inv_req["query"] == "?limit=20&project_id=prj_e2e&status=paid&status=paid_over"
    assert list_inv_req["auth_prefix"] == "HMAC-SHA256 pk_test_agent_pay"


async def test_tool_error_handler_redacts_secrets_and_blocks_near_withdrawal() -> None:
    """Verify upstream errors and invalid NEAR withdrawal return safe redacted dicts to the agent."""
    payment_secret = "sk_test_ultra_secret_pay"
    payout_secret = "sk_test_ultra_secret_payout"

    def error_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            409,
            json={
                "type": "about:blank",
                "title": "Conflict",
                "status": 409,
                "detail": f"Conflict echoing {payment_secret} and {payout_secret} and whsec_leak_999",
                "code": "conflict",
                "field": "external_order_id",
            },
        )

    def scripted_model(messages: list[ModelMessage], _info: AgentInfo) -> ModelResponse:
        if len(messages) == 1:
            return ModelResponse(
                parts=[
                    ToolCallPart(
                        "create_invoice",
                        {"amount": "10.00", "currency": "USDT", "external_order_id": "dup-1"},
                        tool_call_id="err1",
                    ),
                    ToolCallPart(
                        "create_withdrawal",
                        {
                            "destination_address": "alice.near",
                            "network": "NEAR",
                            "currency": "USDT",
                            "amount": "10.00",
                            "external_order_id": "wdr-near",
                        },
                        tool_call_id="err2",
                    ),
                ]
            )
        return ModelResponse(parts=[TextPart("Handled errors safely.")])

    async with PaymosCapability(
        api_key="pk_test_err_key",
        api_secret=payment_secret,
        project_id="prj_err",
        payout_api_key="rk_test_err_payout",
        payout_api_secret=payout_secret,
        enable_payout_tools=True,
        transport=httpx.MockTransport(error_handler),
    ) as paymos:
        agent = Agent(FunctionModel(scripted_model), capabilities=[paymos])
        result = await agent.run("Test error redaction and NEAR withdrawal guard.")

    returns = {
        part.tool_name: part.content
        for msg in result.all_messages()
        for part in getattr(msg, "parts", [])
        if isinstance(part, ToolReturnPart)
    }

    inv_err = returns["create_invoice"]
    assert inv_err["ok"] is False
    assert inv_err["status"] == 409
    assert inv_err["code"] == "conflict"
    assert inv_err["field"] == "external_order_id"
    dumped = json.dumps(inv_err)
    assert payment_secret not in dumped
    assert payout_secret not in dumped
    assert "whsec_leak_999" not in dumped
    assert "[REDACTED]" in dumped

    wdr_err = returns["create_withdrawal"]
    assert wdr_err["ok"] is False
    assert wdr_err["code"] == "validation_error"
    assert "deposit-only" in wdr_err["detail"]


async def test_standalone_create_paymos_toolset_with_prefix() -> None:
    recorded: list[dict[str, Any]] = []
    transport = _build_full_mock_paymos(recorded)

    toolset = create_paymos_toolset(
        api_key="pk_test_agent_pay",
        api_secret="sk_test_agent_pay_secret",
        project_id="prj_e2e",
        tool_prefix="paymos",
        transport=transport,
        clock=lambda: 1700000000.0,
    )

    def model_fn(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        if len(messages) == 1:
            names = {t.name for t in info.function_tools}
            assert "paymos_get_invoice" in names
            assert "paymos_get_balances" not in names
            return ModelResponse(
                parts=[ToolCallPart("paymos_get_invoice", {"invoice_id": "inv_e2e_1"}, tool_call_id="p1")]
            )
        return ModelResponse(parts=[TextPart("Fetched prefixed invoice.")])

    agent = Agent(FunctionModel(model_fn), toolsets=[toolset])
    result = await agent.run("Fetch invoice inv_e2e_1")
    assert result.output == "Fetched prefixed invoice."
    assert len(recorded) == 1


async def test_capability_prefix_tools_and_trailing_underscore_normalization() -> None:
    recorded: list[dict[str, Any]] = []
    transport = _build_full_mock_paymos(recorded)

    async with PaymosCapability(
        api_key="pk_test_agent_pay",
        api_secret="sk_test_agent_pay_secret",
        project_id="prj_e2e",
        tool_prefix="paymos_",  # trailing underscore normalized cleanly to single underscore
        transport=transport,
        clock=lambda: 1700000000.0,
    ) as paymos:
        assert "paymos_create_invoice" in paymos.get_instructions()
        assert "paymos__create_invoice" not in paymos.get_instructions()

        def model_fn(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
            if len(messages) == 1:
                names = {t.name for t in info.function_tools}
                assert "paymos_get_invoice" in names
                assert "paymos__get_invoice" not in names
                return ModelResponse(
                    parts=[ToolCallPart("paymos_get_invoice", {"invoice_id": "inv_e2e_1"}, tool_call_id="p2")]
                )
            return ModelResponse(parts=[TextPart("Prefixed capability ok.")])

        agent = Agent(FunctionModel(model_fn), capabilities=[paymos])
        result = await agent.run("Fetch invoice inv_e2e_1")
        assert result.output == "Prefixed capability ok."
        assert len(recorded) == 1


def test_toolset_constructor_validates_before_creating_any_client(monkeypatch: pytest.MonkeyPatch) -> None:
    created: list[Any] = []
    orig_init = AsyncPaymosClient.__init__

    def spy_init(self: AsyncPaymosClient, *args: Any, **kwargs: Any) -> None:
        created.append((args, kwargs))
        orig_init(self, *args, **kwargs)

    monkeypatch.setattr(AsyncPaymosClient, "__init__", spy_init)

    # Payment key valid, payout key wrong scope -> must raise BEFORE creating payment client
    with pytest.raises(PaymosScopeError):
        PaymosToolset(
            api_key="pk_test_good",
            api_secret="sk_test_good",
            payout_api_key="pk_test_wrong_scope",
            payout_api_secret="sk_test_payout",
            enable_payout_tools=True,
        )
    assert created == []

    # Invalid base_url -> must raise BEFORE creating any client
    with pytest.raises(PaymosConfigurationError):
        PaymosToolset(
            api_key="pk_test_good",
            api_secret="sk_test_good",
            base_url="http://127.0.0.1",
        )
    assert created == []

    # Invalid project_id / timeout_seconds / max_retries / base_delay_seconds -> zero clients created
    for bad_kwargs in (
        {"project_id": "   "},
        {"project_id": "prj_bad\r\n"},
        {"timeout_seconds": -1},
        {"timeout_seconds": float("nan")},
        {"max_retries": -1},
        {"base_delay_seconds": -0.5},
    ):
        with pytest.raises(PaymosConfigurationError):
            PaymosToolset(api_key="pk_test_good", api_secret="sk_test_good", **bad_kwargs)
    assert created == []

    # Invalid tool_prefix in create_paymos_toolset -> zero clients created
    with pytest.raises(PaymosConfigurationError):
        create_paymos_toolset(api_key="pk_test_good", api_secret="sk_test_good", tool_prefix="___")
    assert created == []

    # Invalid instructions in PaymosCapability -> zero clients created
    with pytest.raises(PaymosConfigurationError):
        PaymosCapability(api_key="pk_test_good", api_secret="sk_test_good", instructions="   ")
    assert created == []


async def test_project_id_validation_and_override_with_caller_payment_client() -> None:
    recorded: list[dict[str, Any]] = []
    transport = _build_full_mock_paymos(recorded)

    caller_pay = AsyncPaymosClient(
        api_key="pk_test_agent_pay",
        api_secret="sk_test_agent_pay_secret",
        project_id="prj_client_default",
        transport=transport,
        clock=lambda: 1700000000.0,
    )

    # Invalid project_id must fail even when payment_client is provided
    for bad_project_id in ("", "   ", "prj_1\r\nX-Injected: 1", "prj_1\x00"):
        with pytest.raises(PaymosConfigurationError):
            PaymosToolset(payment_client=caller_pay, project_id=bad_project_id)

    # Valid project_id override passed alongside payment_client must be honored by create_invoice
    def model_fn(messages: list[ModelMessage], _info: AgentInfo) -> ModelResponse:
        if len(messages) == 1:
            return ModelResponse(
                parts=[
                    ToolCallPart(
                        "create_invoice",
                        {"amount": "15.00", "currency": "USD", "external_order_id": "ord-override-1"},
                        tool_call_id="ov1",
                    )
                ]
            )
        return ModelResponse(parts=[TextPart("Created with override project_id.")])

    async with PaymosCapability(
        payment_client=caller_pay,
        project_id="prj_override",
    ) as cap:
        assert "prj_override" in cap.get_instructions()
        agent = Agent(FunctionModel(model_fn), capabilities=[cap])
        result = await agent.run("Create invoice using overridden project_id")
        assert result.output == "Created with override project_id."

    assert len(recorded) == 1
    assert recorded[0]["body"]["project_id"] == "prj_override"
    await caller_pay.aclose()


async def test_resource_lifecycle_closes_owned_clients_and_preserves_caller_clients() -> None:
    recorded: list[dict[str, Any]] = []
    transport = _build_full_mock_paymos(recorded)

    def single_call_model(tool_name: str):
        def _model(messages: list[ModelMessage], _info: AgentInfo) -> ModelResponse:
            if len(messages) == 1:
                return ModelResponse(
                    parts=[ToolCallPart(tool_name, {"invoice_id": "inv_e2e_1"}, tool_call_id="lc1")]
                )
            return ModelResponse(parts=[TextPart("done")])

        return _model

    # 1. async with PaymosToolset(...)
    async with PaymosToolset(
        api_key="pk_test_agent_pay",
        api_secret="sk_test_agent_pay_secret",
        project_id="prj_e2e",
        transport=transport,
        clock=lambda: 1700000000.0,
    ) as toolset:
        assert toolset.payment_client is not None
        await toolset.payment_client.get_invoice("inv_e2e_1")
        assert toolset.payment_client.is_closed is False
    assert toolset.payment_client.is_closed is True

    # 2. async with create_paymos_toolset(..., tool_prefix="paymos")
    prefixed = create_paymos_toolset(
        api_key="pk_test_agent_pay",
        api_secret="sk_test_agent_pay_secret",
        project_id="prj_e2e",
        tool_prefix="paymos",
        transport=transport,
        clock=lambda: 1700000000.0,
    )
    inner_toolset = prefixed.wrapped  # type: ignore[attr-defined]
    assert isinstance(inner_toolset, PaymosToolset)
    assert inner_toolset.payment_client is not None
    async with prefixed:
        await inner_toolset.payment_client.get_invoice("inv_e2e_1")
        assert inner_toolset.payment_client.is_closed is False
    assert inner_toolset.payment_client.is_closed is True

    # 3. async with PaymosCapability(...) wrapping Agent runs
    async with PaymosCapability(
        api_key="pk_test_agent_pay",
        api_secret="sk_test_agent_pay_secret",
        project_id="prj_e2e",
        transport=transport,
        clock=lambda: 1700000000.0,
    ) as cap:
        assert cap.toolset.payment_client is not None
        agent = Agent(FunctionModel(single_call_model("get_invoice")), capabilities=[cap])
        await agent.run("Run 1 inside capability context")
        # Outer capability ref-count holds client open between nested agent runs
        assert cap.toolset.payment_client.is_closed is False
        await agent.run("Run 2 inside capability context")
        assert cap.toolset.payment_client.is_closed is False
    assert cap.toolset.payment_client.is_closed is True

    # 4. async with Agent(..., toolsets=[...])
    standalone_ts = PaymosToolset(
        api_key="pk_test_agent_pay",
        api_secret="sk_test_agent_pay_secret",
        project_id="prj_e2e",
        transport=transport,
        clock=lambda: 1700000000.0,
    )
    assert standalone_ts.payment_client is not None
    async with Agent(FunctionModel(single_call_model("get_invoice")), toolsets=[standalone_ts]) as ctx_agent:
        await ctx_agent.run("Run inside Agent context")
        assert standalone_ts.payment_client.is_closed is False
    assert standalone_ts.payment_client.is_closed is True

    # 5. Multiple sequential await agent.run() calls WITHOUT outer async with:
    #    each run closes owned clients on exit and lazily recreates on the next run!
    reuse_cap = PaymosCapability(
        api_key="pk_test_agent_pay",
        api_secret="sk_test_agent_pay_secret",
        project_id="prj_e2e",
        transport=transport,
        clock=lambda: 1700000000.0,
    )
    assert reuse_cap.toolset.payment_client is not None
    reuse_agent = Agent(FunctionModel(single_call_model("get_invoice")), capabilities=[reuse_cap])
    res1 = await reuse_agent.run("Sequential run 1")
    assert res1.output == "done"
    assert reuse_cap.toolset.payment_client.is_closed is True
    res2 = await reuse_agent.run("Sequential run 2")
    assert res2.output == "done"
    assert reuse_cap.toolset.payment_client.is_closed is True

    # 6. Caller-owned payment_client & payout_client are NEVER closed on toolset/capability exit
    caller_pay = AsyncPaymosClient(
        api_key="pk_test_agent_pay",
        api_secret="sk_test_agent_pay_secret",
        project_id="prj_e2e",
        transport=transport,
        clock=lambda: 1700000000.0,
    )
    caller_payout = AsyncPaymosClient(
        api_key="rk_test_agent_payout",
        api_secret="sk_test_agent_payout_secret",
        transport=transport,
        clock=lambda: 1700000000.0,
    )
    async with PaymosCapability(
        payment_client=caller_pay,
        payout_client=caller_payout,
        enable_payout_tools=True,
    ) as caller_cap:
        await caller_pay.get_invoice("inv_e2e_1")
        await caller_payout.get_balances()
        assert caller_pay.is_closed is False
        assert caller_payout.is_closed is False
        caller_agent = Agent(FunctionModel(single_call_model("get_invoice")), capabilities=[caller_cap])
        await caller_agent.run("Run with caller-owned clients")
    # Caller still owns both clients -> NOT closed!
    assert caller_pay.is_closed is False
    assert caller_payout.is_closed is False
    await caller_pay.aclose()
    await caller_payout.aclose()
    assert caller_pay.is_closed is True
    assert caller_payout.is_closed is True


async def test_tool_returns_paymos_error_not_validation_error_on_malformed_200() -> None:
    def bad_200(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "invoice_id": 999,
                "leaked_secret": "sk_test_malformed_200_secret",
                "raw_payload_marker": "do_not_leak_raw_dict",
            },
        )

    def model_fn(messages: list[ModelMessage], _info: AgentInfo) -> ModelResponse:
        if len(messages) == 1:
            return ModelResponse(parts=[ToolCallPart("get_invoice", {"invoice_id": "inv_1"}, tool_call_id="m1")])
        return ModelResponse(parts=[TextPart("Handled malformed 200.")])

    async with PaymosCapability(
        api_key="pk_test_malformed",
        api_secret="sk_test_malformed_200_secret",
        project_id="prj_1",
        transport=httpx.MockTransport(bad_200),
    ) as cap:
        agent = Agent(FunctionModel(model_fn), capabilities=[cap])
        result = await agent.run("Fetch invoice inv_1")

    tool_returns = [
        part.content
        for msg in result.all_messages()
        for part in getattr(msg, "parts", [])
        if isinstance(part, ToolReturnPart)
    ]
    assert len(tool_returns) == 1
    err_dict = tool_returns[0]
    assert err_dict["ok"] is False
    assert err_dict["code"] == "paymos_error"
    assert err_dict["code"] != "validation_error"
    dumped = json.dumps(err_dict)
    assert "sk_test_malformed_200_secret" not in dumped
    assert "do_not_leak_raw_dict" not in dumped
