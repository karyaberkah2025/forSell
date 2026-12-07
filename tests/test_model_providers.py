from __future__ import annotations

import json
import os
import unittest

from engine.hypothesis_engine import HypothesisDraft
from engine.model_providers import (
    AnthropicMessagesClient,
    ModelProviderError,
    OpenAIResponsesClient,
    OpenAICompatibleChatClient,
    OllamaChatClient,
    hypothesis_provider_from_environment,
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


class OpenAICompatibleProviderTests(unittest.TestCase):
    def test_chat_completions_json_mode_and_local_schema_validation(self):
        opener = _CaptureOpener({
            "choices": [{
                "finish_reason": "stop",
                "message": {"role": "assistant", "content": json.dumps(_hypothesis_response())},
            }],
        })
        client = OpenAICompatibleChatClient(
            api_key="unit-test-key", model="deepseek-test",
            base_url="https://api.deepseek.com", opener=opener,
        )
        result = client.complete_json(
            "propose_hypotheses",
            {"question": "test a bounded arithmetic hypothesis", "scope": "unit vector"},
        )
        self.assertEqual(result, _hypothesis_response())
        self.assertEqual(opener.request.full_url, "https://api.deepseek.com/chat/completions")
        self.assertEqual(opener.request.get_header("Authorization"), "Bearer unit-test-key")
        body = json.loads(opener.request.data)
        self.assertEqual(body["response_format"], {"type": "json_object"})
        self.assertIn("JSON object", body["messages"][0]["content"])
        self.assertFalse(body["stream"])

    def test_chat_completions_rejects_truncation_and_invalid_schema(self):
        truncated = OpenAICompatibleChatClient(
            api_key="key", model="model", base_url="https://api.deepseek.com",
            opener=_CaptureOpener({
                "choices": [{
                    "finish_reason": "length",
                    "message": {"role": "assistant", "content": json.dumps(_hypothesis_response())},
                }],
            }),
        )
        with self.assertRaises(ModelProviderError):
            truncated.complete_json("propose_hypotheses", {"question": "q", "scope": "s"})
        invalid = OpenAICompatibleChatClient(
            api_key="key", model="model", base_url="https://api.deepseek.com",
            opener=_CaptureOpener({
                "choices": [{
                    "finish_reason": "stop",
                    "message": {"role": "assistant", "content": json.dumps({"hypotheses": [{"title": "missing fields"}]})},
                }],
            }),
        )
        with self.assertRaises(ModelProviderError):
            invalid.complete_json("propose_hypotheses", {"question": "q", "scope": "s"})

    def test_factory_constructs_all_requested_cloud_byok_adapters(self):
        from unittest.mock import patch
        settings = {
            "FORESELL_DEEPSEEK_API_KEY": "deepseek-key",
            "FORESELL_DEEPSEEK_MODEL": "deepseek-test",
            "FORESELL_GEMINI_API_KEY": "gemini-key",
            "FORESELL_GEMINI_MODEL": "gemini-test",
            "FORESELL_QWEN_API_KEY": "qwen-key",
            "FORESELL_QWEN_MODEL": "qwen-test",
            "FORESELL_QWEN_BASE_URL": "https://workspace.ap-southeast-1.maas.aliyuncs.com/compatible-mode/v1",
            "FORESELL_GROK_API_KEY": "grok-key",
            "FORESELL_GROK_MODEL": "grok-test",
        }
        expected_bases = {
            "deepseek": "https://api.deepseek.com",
            "gemini": "https://generativelanguage.googleapis.com/v1beta/openai",
            "qwen": settings["FORESELL_QWEN_BASE_URL"],
            "grok": "https://api.x.ai/v1",
        }
        with patch.dict(os.environ, settings, clear=True):
            for name, base_url in expected_bases.items():
                provider = hypothesis_provider_from_environment(
                    provider=name, opener=_CaptureOpener({"choices": []}),
                )
                self.assertIsInstance(provider, StructuredModelHypothesisProvider)
                self.assertIsInstance(provider.client, OpenAICompatibleChatClient)
                self.assertEqual(provider.client.base_url, base_url)

    def test_qwen_requires_a_real_region_workspace_endpoint(self):
        from unittest.mock import patch
        with patch.dict(os.environ, {
            "FORESELL_QWEN_API_KEY": "qwen-key",
            "FORESELL_QWEN_MODEL": "qwen-model",
        }, clear=True):
            with self.assertRaises(ModelProviderError):
                hypothesis_provider_from_environment(provider="qwen")

    def test_ollama_local_adapter_requires_no_cloud_key_and_uses_schema_format(self):
        opener = _CaptureOpener({
            "done": True,
            "message": {"role": "assistant", "content": json.dumps(_hypothesis_response())},
        })
        client = OllamaChatClient(model="local-model", opener=opener)
        self.assertEqual(
            client.complete_json("propose_hypotheses", {"question": "q", "scope": "s"}),
            _hypothesis_response(),
        )
        self.assertEqual(opener.request.full_url, "http://127.0.0.1:11434/api/chat")
        self.assertNotIn("Authorization", opener.request.headers)
        self.assertFalse(json.loads(opener.request.data)["stream"])

    def test_provider_base_url_rejects_non_loopback_plain_http_and_credentials(self):
        with self.assertRaises(ValueError):
            OpenAICompatibleChatClient(api_key="key", model="model", base_url="http://api.example.com")
        with self.assertRaises(ValueError):
            OpenAICompatibleChatClient(
                api_key="key", model="model", base_url="https://user:pass@api.example.com",
            )




if __name__ == "__main__":
    unittest.main()
