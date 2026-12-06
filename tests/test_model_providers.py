from __future__ import annotations

import json
import os
import unittest

from engine.hypothesis_engine import HypothesisDraft
from engine.model_providers import (
    AnthropicMessagesClient,
    ModelProviderError,
    OpenAIResponsesClient,
    StructuredModelHypothesisProvider,
)


class _Response:
    def __init__(self, payload: dict, status: int = 200):
        self.payload = json.dumps(payload).encode("utf-8")
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return None

    def read(self, maximum: int = -1):
        return self.payload[:maximum]


class _CaptureOpener:
    def __init__(self, payload: dict, status: int = 200):
        self.payload = payload
        self.status = status
        self.request = None
        self.timeout = None

    def __call__(self, request, timeout):
        self.request = request
        self.timeout = timeout
        return _Response(self.payload, self.status)


def _hypothesis_response() -> dict:
    return {
        "hypotheses": [{
            "title": "A bounded arithmetic claim",
            "statement": "The mean of the values 1, 2 and 3 is 2.",
            "rationale": "Direct arithmetic over the declared finite vector.",
            "predictions": ["The registered descriptive method returns mean 2."],
            "falsification_conditions": ["The result differs from 2."],
            "source_ids": [],
        }]
    }


class OpenAIResponsesProviderTests(unittest.TestCase):
    def test_openai_structured_outputs_constructs_typed_hypotheses(self):
        opener = _CaptureOpener({
            "status": "completed",
            "output": [{
                "type": "message",
                "content": [{
                    "type": "output_text",
                    "text": json.dumps(_hypothesis_response()),
                }],
            }],
        })
        client = OpenAIResponsesClient(
            api_key="unit-test-key",
            model="test-model",
            opener=opener,
        )
        provider = StructuredModelHypothesisProvider(client)
        result = provider.propose_hypotheses(
            type("Request", (), {
                "question": "Compare a pharmacy drug hypothesis with a physics model, hadith and Quranic tafsir",
                "scope": "Pharmacology and theoretical physics",
            })(),
            (),
        )
        self.assertEqual(len(result), 1)
        self.assertIs(type(result[0]), HypothesisDraft)
        self.assertEqual(result[0].source_ids, ())
        request = opener.request
        self.assertEqual(request.full_url, "https://api.openai.com/v1/responses")
        body = json.loads(request.data)
        self.assertEqual(body["text"]["format"]["type"], "json_schema")
        self.assertTrue(body["text"]["format"]["strict"])
        self.assertFalse(body["store"])
        self.assertEqual(
            {item["domain_id"] for item in json.loads(body["input"])["domain_context"]["domains"]},
            {
                "pharmacy", "physics", "quranic_studies",
                "hadith_studies", "islamic_scholarship",
            },
        )
        self.assertIn("Pharmacy and pharmaceutical sciences standards", body["instructions"])
        self.assertIn("Physics standards", body["instructions"])
        self.assertIn("Hadith studies and criticism standards", body["instructions"])
        self.assertIn("Islamic scholarship, tafsir and jurisprudence standards", body["instructions"])
        self.assertEqual(request.get_header("Authorization"), "Bearer unit-test-key")

    def test_openai_refusal_and_incomplete_responses_are_not_accepted(self):
        refusal = OpenAIResponsesClient(
            api_key="key",
            model="model",
            opener=_CaptureOpener({
                "status": "completed",
                "output": [{
                    "type": "message",
                    "content": [{"type": "refusal", "refusal": "refused"}],
                }],
            }),
        )
        with self.assertRaises(ModelProviderError):
            refusal._complete("system", "prompt", {"type": "object"})

        incomplete = OpenAIResponsesClient(
            api_key="key",
            model="model",
            opener=_CaptureOpener({"status": "incomplete", "output": []}),
        )
        with self.assertRaises(ModelProviderError):
            incomplete._complete("system", "prompt", {"type": "object"})

    def test_api_key_is_required_but_model_can_be_passed_explicitly(self):
        key_before = os.environ.pop("FORESELL_OPENAI_API_KEY", None)
        model_before = os.environ.pop("FORESELL_OPENAI_MODEL", None)
        try:
            with self.assertRaises(ModelProviderError):
                OpenAIResponsesClient.from_environment(model="explicit-model")
            os.environ["FORESELL_OPENAI_API_KEY"] = "temporary-test-key"
            client = OpenAIResponsesClient.from_environment(model="explicit-model")
            self.assertEqual(client.model, "explicit-model")
        finally:
            if key_before is not None:
                os.environ["FORESELL_OPENAI_API_KEY"] = key_before
            else:
                os.environ.pop("FORESELL_OPENAI_API_KEY", None)
            if model_before is not None:
                os.environ["FORESELL_OPENAI_MODEL"] = model_before
            else:
                os.environ.pop("FORESELL_OPENAI_MODEL", None)


class AnthropicMessagesProviderTests(unittest.TestCase):
    def test_anthropic_structured_outputs_designs_a_registered_plan(self):
        response = {
            "stop_reason": "end_turn",
            "content": [{
                "type": "text",
                "text": json.dumps({
                    "plans": [{
                        "name": "Mean arithmetic",
                        "method": "statistics.descriptive.v1",
                        "input_payload_json": '{"values":[1,2,3]}',
                        "parameters_json": "{}",
                        "hypothesis_ids": ["a" * 64],
                        "seed": None,
                        "rationale": "Deterministic computation of the declared vector.",
                    }]
                }),
            }],
        }
        opener = _CaptureOpener(response)
        client = AnthropicMessagesClient(
            api_key="unit-test-anthropic-key",
            model="claude-test-model",
            opener=opener,
        )
        provider = StructuredModelHypothesisProvider(client)
        request = type("Request", (), {"question": "Mean?", "scope": "Three values"})()
        plan = provider.design_experiments(
            request,
            ({"hypothesis_id": "a" * 64, "statement": "Mean is 2."},),
            (),
            ("statistics.descriptive.v1",),
            1,
        )[0]
        self.assertEqual(plan.method, "statistics.descriptive.v1")
        self.assertEqual(plan.input_payload, {"values": [1, 2, 3]})
        body = json.loads(opener.request.data)
        self.assertEqual(
            body["output_config"]["format"]["type"],
            "json_schema",
        )
        self.assertEqual(opener.request.get_header("X-api-key"), "unit-test-anthropic-key")
        self.assertEqual(opener.request.get_header("Anthropic-version"), "2026-10-21")

    def test_anthropic_plan_float_inputs_are_rejected_by_canonical_contract(self):
        response = {
            "stop_reason": "end_turn",
            "content": [{
                "type": "text",
                "text": json.dumps({
                    "plans": [{
                        "name": "Invalid floating point plan",
                        "method": "statistics.descriptive.v1",
                        "input_payload_json": '{"values":[1.25,2.5]}',
                        "parameters_json": "{}",
                        "hypothesis_ids": ["a" * 64],
                        "seed": None,
                        "rationale": "A deliberately invalid floating-point payload.",
                    }]
                }),
            }],
        }
        provider = StructuredModelHypothesisProvider(AnthropicMessagesClient(
            api_key="key", model="model", opener=_CaptureOpener(response),
        ))
        request = type("Request", (), {"question": "q", "scope": "s"})()
        with self.assertRaises(ModelProviderError):
            provider.design_experiments(
                request, ({"hypothesis_id": "a" * 64},), (),
                ("statistics.descriptive.v1",), 1,
            )

    def test_incomplete_anthropic_response_is_rejected(self):
        client = AnthropicMessagesClient(
            api_key="key",
            model="model",
            opener=_CaptureOpener({
                "stop_reason": "max_tokens",
                "content": [{"type": "text", "text": "{}"}],
            }),
        )
        with self.assertRaises(ModelProviderError):
            client._complete("system", "prompt", {"type": "object"})


if __name__ == "__main__":
    unittest.main()
