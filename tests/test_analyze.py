"""The real SDK runs against a mocked HTTP transport, so requests are checked as sent."""

import json

import anthropic
import httpx2
import pytest

from ioc_triage.analyze import BATCH_SIZE, analyze, rule_verdict
from ioc_triage.models import IOC, EnrichedIOC, IOCType, Signal, SourceResult, Status


def item(value="evil.example", *signals, kind=IOCType.DOMAIN, context="click evil.example"):
    results = tuple(
        SourceResult(f"S{n}", Status.OK, "summary", signal) for n, signal in enumerate(signals)
    )
    return EnrichedIOC(IOC(kind, value, context), results)


def finding(index=0, **changes):
    return {
        "id": index,
        "verdict": "malicious",
        "confidence": "high",
        "rationale": "Two sources agree.",
        "techniques": [{"id": "T1566.002", "name": "Spearphishing Link"}],
        "recommended_action": "Block it.",
        **changes,
    }


class FakeClaude:
    def __init__(self, findings=(), status=200, stop_reason="end_turn", text=None):
        self.requests = []
        self.findings, self.status = findings, status
        self.stop_reason, self.text = stop_reason, text
        self.client = anthropic.Anthropic(
            api_key="test",
            max_retries=0,
            http_client=anthropic.DefaultHttpxClient(transport=httpx2.MockTransport(self.reply)),
        )

    def reply(self, request):
        self.requests.append((request, json.loads(request.content)))
        if self.status != 200:
            error = {"type": "error", "error": {"type": "api_error", "message": "no"}}
            return httpx2.Response(self.status, json=error)
        text = self.text or json.dumps({"findings": list(self.findings)})
        content = [] if self.stop_reason == "refusal" else [{"type": "text", "text": text}]
        return httpx2.Response(
            200,
            json={
                "id": "msg_1",
                "type": "message",
                "role": "assistant",
                "model": "claude-opus-5-5",
                "content": content,
                "stop_reason": self.stop_reason,
                "stop_sequence": None,
                "usage": {"input_tokens": 1, "output_tokens": 1},
            },
        )


def test_claude_verdict_is_used():
    fake = FakeClaude([finding()])
    [result], warnings = analyze([item()], fake.client)
    assert warnings == []
    assert result.verdict.verdict == "malicious"
    assert result.verdict.techniques[0].id == "T1566.002"
    assert result.verdict.origin == "claude-opus-5-5"


def test_request_shape():
    fake = FakeClaude([finding()])
    analyze([item()], fake.client)
    request, body = fake.requests[0]
    assert body["fallbacks"] == "default"
    assert "server-side-fallback-2026-07-01" in request.headers["anthropic-beta"]
    assert body["output_config"]["format"]["type"] == "json_schema"
    sent = json.loads(body["messages"][0]["content"])
    assert sent[0]["untrusted_snippet"] == "click evil.example"


def test_no_context_keeps_the_snippet_local():
    fake = FakeClaude([finding()])
    analyze([item(context="private words")], fake.client, include_context=False)
    assert b"private words" not in fake.requests[0][0].content


def test_fallbacks_are_not_sent_to_models_without_them():
    fake = FakeClaude([finding()])
    analyze([item()], fake.client, model="claude-haiku-5-5")
    assert "fallbacks" not in fake.requests[0][1]


def test_invented_ids_and_bad_techniques_are_dropped():
    techniques = [{"id": "T99", "name": "x"}, {"id": "T1566", "name": "Phishing"}]
    fake = FakeClaude([finding(techniques=techniques), finding(7), finding(-1)])
    results, _ = analyze([item()], fake.client)
    assert len(results) == 1
    assert [t.id for t in results[0].verdict.techniques] == ["T1566"]


def test_skipped_indicator_falls_back_to_rules():
    fake = FakeClaude([finding(0)])
    results, warnings = analyze([item(), item("b.example", Signal.SUSPICIOUS)], fake.client)
    assert [r.verdict.origin for r in results] == ["claude-opus-5-5", "rules"]
    assert "skipped" in warnings[0]


@pytest.mark.parametrize(
    ("options", "reason"),
    [
        ({"status": 401}, "credentials were rejected"),
        ({"status": 429}, "rate limit"),
        ({"status": 500}, "HTTP 500"),
        ({"stop_reason": "refusal"}, "declined"),
        ({"stop_reason": "max_tokens"}, "cut off"),
        ({"text": '{"findings": [{"id": 0}]}'}, "expected format"),
        ({"stop_reason": "max_tokens", "text": '{"findings": [{'}, ""),
    ],
)
def test_failures_fall_back_to_rules(options, reason):
    fake = FakeClaude([finding()], **options)
    [result], warnings = analyze([item("a.example", Signal.MALICIOUS)], fake.client)
    assert result.verdict.origin == "rules"
    assert result.verdict.verdict == "malicious"
    assert reason in warnings[0]


def test_large_inputs_are_batched():
    fake = FakeClaude([finding(n) for n in range(BATCH_SIZE)])
    results, warnings = analyze([item(f"h{n}.example") for n in range(BATCH_SIZE + 1)], fake.client)
    assert len(fake.requests) == 2
    assert len(results) == BATCH_SIZE + 1
    assert warnings == []


@pytest.mark.parametrize(
    ("signals", "verdict", "confidence"),
    [
        ([Signal.MALICIOUS, Signal.MALICIOUS], "malicious", "high"),
        ([Signal.MALICIOUS, Signal.NO_DETECTIONS], "malicious", "medium"),
        ([Signal.SUSPICIOUS], "suspicious", "low"),
        ([Signal.NO_DETECTIONS], "unknown", "low"),
        ([], "unknown", "low"),
    ],
)
def test_rules(signals, verdict, confidence):
    result = rule_verdict(item("a.example", *signals))
    assert (result.verdict, result.confidence) == (verdict, confidence)


def test_rules_on_internal_address():
    result = rule_verdict(item("10.0.0.1", kind=IOCType.IPV4))
    assert "Internal" in result.rationale
