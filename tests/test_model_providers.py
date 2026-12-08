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


class MultiModelResearchProviderTests(unittest.TestCase):
    def test_hypotheses_are_merged_and_model_disagreement_is_inconclusive(self):
        from engine.hypothesis_engine import (
            ExperimentPlan, HypothesisAssessment, HypothesisCritique, HypothesisDraft,
        )
        from engine.model_providers import MultiModelHypothesisResearchProvider

        hypothesis_id = "a" * 64

        class Member:
            def __init__(self, name, status):
                self.name = name
                self.status = status

            def propose_hypotheses(self, request, knowledge_context):
                return (HypothesisDraft(
                    title="Candidate",
                    statement="A testable claim",
                    rationale=self.name + " rationale",
                    predictions=("prediction " + self.name,),
                    falsification_conditions=("falsifier " + self.name,),
                ),)

            def design_experiments(self, request, hypotheses, observations, available_methods, iteration):
                return (ExperimentPlan(
                    name="test plan",
                    method="statistics.descriptive.v1",
                    input_payload={"values": [1, 2, 3]},
                    parameters={},
                    hypothesis_ids=(hypothesis_id,),
                    rationale=self.name + " plan",
                ),)

            def evaluate_results(self, request, hypotheses, observations, iteration):
                return (HypothesisAssessment(
                    hypothesis_id=hypothesis_id,
                    status=self.status,
                    rationale=self.name + " assessment",
                    confidence=0.8 if self.name == "gpt" else 0.6,
                    observation_ids=("b" * 64,),
                ),)

            def adversarial_critique(self, request, hypotheses, observations, assessments, iteration):
                return (HypothesisCritique(
                    hypothesis_id=hypothesis_id,
                    weaknesses=(self.name + " weakness",),
                    alternative_explanations=(self.name + " alternative",),
                    discriminating_tests=(self.name + " test",),
                ),)

            def revise_hypotheses(self, request, hypotheses, assessments, critiques, observations, iteration):
                return self.propose_hypotheses(request, ())

        ensemble = MultiModelHypothesisResearchProvider({
            "gpt": Member("gpt", "supported_by_computation"),
            "gemini": Member("gemini", "contradicted_by_computation"),
        })
        request = type("Request", (), {"question": "q", "scope": "s"})()
        proposals = ensemble.propose_hypotheses(request, ())
        self.assertEqual(len(proposals), 1)
        self.assertIn("gpt rationale", proposals[0].rationale)
        self.assertIn("gemini rationale", proposals[0].rationale)
        self.assertEqual(set(proposals[0].predictions), {"prediction gpt", "prediction gemini"})

        plans = ensemble.design_experiments(request, (), (), ("statistics.descriptive.v1",), 1)
        self.assertEqual(len(plans), 1)
        self.assertIn("gemini", plans[0].rationale)
        self.assertIn("gpt", plans[0].rationale)

        active_hypotheses = ({"hypothesis_id": hypothesis_id},)
        assessments = ensemble.evaluate_results(request, active_hypotheses, (), 1)
        self.assertEqual(assessments[0].status, "inconclusive")
        self.assertEqual(assessments[0].confidence, 0.6)

        critiques = ensemble.adversarial_critique(request, active_hypotheses, (), assessments, 1)
        self.assertEqual(
            set(critiques[0].weaknesses),
            {"gpt: gpt weakness", "gemini: gemini weakness"},
        )
        revisions = ensemble.revise_hypotheses(request, active_hypotheses, assessments, critiques, (), 1)
        self.assertEqual(len(revisions), 1)

    def test_each_ensemble_member_must_assess_and_critique_every_hypothesis(self):
        from engine.hypothesis_engine import HypothesisAssessment, HypothesisCritique
        from engine.model_providers import ModelProviderError, MultiModelHypothesisResearchProvider

        hypothesis_ids = ("a" * 64, "b" * 64)

        class Member:
            def __init__(self, omitted_assessment=False, omitted_critique=False):
                self.omitted_assessment = omitted_assessment
                self.omitted_critique = omitted_critique

            def propose_hypotheses(self, *args):
                return ()

            def design_experiments(self, *args):
                return ()

            def evaluate_results(self, *args):
                ids = hypothesis_ids[:1] if self.omitted_assessment else hypothesis_ids
                return tuple(HypothesisAssessment(
                    hypothesis_id=item,
                    status="inconclusive",
                    rationale="bounded assessment",
                    confidence=0.5,
                    observation_ids=(),
                ) for item in ids)

            def adversarial_critique(self, *args):
                ids = hypothesis_ids[:1] if self.omitted_critique else hypothesis_ids
                return tuple(HypothesisCritique(
                    hypothesis_id=item,
                    weaknesses=("testable weakness",),
                    alternative_explanations=("alternative",),
                    discriminating_tests=("next test",),
                ) for item in ids)

            def revise_hypotheses(self, *args):
                return ()

        request = type("Request", (), {"question": "q", "scope": "s"})()
        active = tuple({"hypothesis_id": item} for item in hypothesis_ids)
        healthy = Member()
        missing_assessment = MultiModelHypothesisResearchProvider({
            "gpt": healthy, "gemini": Member(omitted_assessment=True),
        })
        with self.assertRaisesRegex(ModelProviderError, "gemini.*assessment"):
            missing_assessment.evaluate_results(request, active, (), 1)

        missing_critique = MultiModelHypothesisResearchProvider({
            "gpt": healthy, "gemini": Member(omitted_critique=True),
        })
        with self.assertRaisesRegex(ModelProviderError, "gemini.*critique"):
            missing_critique.adversarial_critique(request, active, (), (), 1)

    def test_ensemble_fails_closed_if_one_provider_fails(self):
        from engine.model_providers import ModelProviderError, MultiModelHypothesisResearchProvider

        class Member:
            def propose_hypotheses(self, request, knowledge_context):
                raise RuntimeError("provider unavailable")

            def design_experiments(self, *args):
                return ()

            def evaluate_results(self, *args):
                return ()

            def adversarial_critique(self, *args):
                return ()

            def revise_hypotheses(self, *args):
                return ()

        class Healthy(Member):
            def propose_hypotheses(self, request, knowledge_context):
                return ()

        ensemble = MultiModelHypothesisResearchProvider({
            "gemini": Member(),
            "gpt": Healthy(),
        })
        request = type("Request", (), {"question": "q", "scope": "s"})()
        with self.assertRaisesRegex(ModelProviderError, "gemini failed"):
            ensemble.propose_hypotheses(request, ())

    def test_factory_defaults_to_six_cloud_byok_providers_with_optional_ollama(self):
        from unittest.mock import patch
        from engine.model_providers import (
            MultiModelHypothesisResearchProvider, hypothesis_provider_from_environment,
        )
        settings = {
            "FORESELL_OPENAI_API_KEY": "gpt-key",
            "FORESELL_OPENAI_MODEL": "gpt-test",
            "FORESELL_ANTHROPIC_API_KEY": "claude-key",
            "FORESELL_ANTHROPIC_MODEL": "claude-test",
            "FORESELL_GEMINI_API_KEY": "gemini-key",
            "FORESELL_GEMINI_MODEL": "gemini-test",
            "FORESELL_DEEPSEEK_API_KEY": "deepseek-key",
            "FORESELL_DEEPSEEK_MODEL": "deepseek-test",
            "FORESELL_QWEN_API_KEY": "qwen-key",
            "FORESELL_QWEN_MODEL": "qwen-test",
            "FORESELL_QWEN_BASE_URL": "https://dashscope.example.invalid/compatible-mode/v1",
            "FORESELL_GROK_API_KEY": "grok-key",
            "FORESELL_GROK_MODEL": "grok-test",
            "FORESELL_REASONING_PROVIDER": "ensemble",
        }
        with patch.dict(os.environ, settings, clear=True):
            provider = hypothesis_provider_from_environment()
        self.assertIsInstance(provider, MultiModelHypothesisResearchProvider)
        self.assertEqual(
            tuple(name for name, _ in provider.providers),
            ("anthropic", "deepseek", "gemini", "grok", "openai", "qwen"),
        )
        self.assertEqual(len(provider.providers), 6)
        metadata = provider.metadata()
        self.assertEqual(metadata["mode"], "ensemble")
        self.assertEqual(
            {item["provider"] for item in metadata["members"]},
            {"openai", "anthropic", "gemini", "deepseek", "qwen", "grok"},
        )
        self.assertTrue(all(item["model"] for item in metadata["members"]))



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
            base_url="http://127.0.0.1:18080/v1", opener=opener,
        )
        result = client.complete_json(
            "propose_hypotheses",
            {"question": "test a bounded arithmetic hypothesis", "scope": "unit vector"},
        )
        self.assertEqual(result, _hypothesis_response())
        self.assertEqual(opener.request.full_url, "http://127.0.0.1:18080/v1/chat/completions")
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
                metadata = provider.metadata()
                self.assertEqual(metadata["provider"], name)
                self.assertEqual(metadata["model"], settings[f"FORESELL_{name.upper()}_MODEL"])
                self.assertEqual(metadata["endpoint"], base_url + "/chat/completions")

    def test_qwen_requires_a_real_region_workspace_endpoint(self):
        from unittest.mock import patch
        with patch.dict(os.environ, {
            "FORESELL_QWEN_API_KEY": "qwen-key",
            "FORESELL_QWEN_MODEL": "qwen-model",
        }, clear=True):
            with self.assertRaises(ModelProviderError):
                hypothesis_provider_from_environment(provider="qwen")

    def test_local_ollama_provider_uses_openai_compatible_chat_completions(self):
        from unittest.mock import patch

        settings = {
            "FORESELL_OLLAMA_MODEL": "qwen2.5:14b",
            "FORESELL_OLLAMA_BASE_URL": "http://127.0.0.1:11434/v1",
        }
        opener = _CaptureOpener({
            "choices": [{
                "finish_reason": "stop",
                "message": {
                    "role": "assistant",
                    "content": json.dumps(_hypothesis_response()),
                },
            }],
        })
        with patch.dict(os.environ, settings, clear=True):
            provider = hypothesis_provider_from_environment(
                provider="ollama", opener=opener,
            )
        self.assertIsInstance(provider, StructuredModelHypothesisProvider)
        self.assertIsInstance(provider.client, OpenAICompatibleChatClient)
        self.assertEqual(provider.client.provider_name, "ollama")
        self.assertEqual(
            provider.client.endpoint,
            "http://127.0.0.1:11434/v1/chat/completions",
        )
        self.assertEqual(provider.metadata()["provider"], "ollama")
        answer = provider.client.complete_json(
            "propose_hypotheses", {"question": "q", "scope": "s"},
        )
        self.assertEqual(answer, _hypothesis_response())
        self.assertEqual(opener.request.get_header("Authorization"), "Bearer ollama")
        self.assertEqual(
            opener.request.full_url,
            "http://127.0.0.1:11434/v1/chat/completions",
        )

    def test_ollama_requires_a_model_and_rejects_non_loopback_plain_http(self):
        from unittest.mock import patch

        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ModelProviderError, "FORESELL_OLLAMA_MODEL"):
                hypothesis_provider_from_environment(provider="ollama")
        with patch.dict(os.environ, {
            "FORESELL_OLLAMA_MODEL": "model",
            "FORESELL_OLLAMA_BASE_URL": "http://ollama.internal:11434/v1",
        }, clear=True):
            with self.assertRaises(ValueError):
                hypothesis_provider_from_environment(provider="ollama")

    def test_explicit_ensemble_can_include_all_six_cloud_vendors_and_ollama(self):
        from unittest.mock import patch
        from engine.model_providers import (
            MultiModelHypothesisResearchProvider, hypothesis_provider_from_environment,
        )
        settings = {
            "FORESELL_OPENAI_API_KEY": "gpt-key",
            "FORESELL_OPENAI_MODEL": "gpt-test",
            "FORESELL_ANTHROPIC_API_KEY": "claude-key",
            "FORESELL_ANTHROPIC_MODEL": "claude-test",
            "FORESELL_GEMINI_API_KEY": "gemini-key",
            "FORESELL_GEMINI_MODEL": "gemini-test",
            "FORESELL_DEEPSEEK_API_KEY": "deepseek-key",
            "FORESELL_DEEPSEEK_MODEL": "deepseek-test",
            "FORESELL_QWEN_API_KEY": "qwen-key",
            "FORESELL_QWEN_MODEL": "qwen-test",
            "FORESELL_QWEN_BASE_URL": "https://dashscope.example.invalid/compatible-mode/v1",
            "FORESELL_GROK_API_KEY": "grok-key",
            "FORESELL_GROK_MODEL": "grok-test",
            "FORESELL_OLLAMA_MODEL": "qwen2.5:14b",
            "FORESELL_REASONING_PROVIDER": "ensemble",
            "FORESELL_ENSEMBLE_PROVIDERS": "openai,anthropic,gemini,deepseek,qwen,grok,ollama",
        }
        with patch.dict(os.environ, settings, clear=True):
            provider = hypothesis_provider_from_environment(
                opener=_CaptureOpener({"choices": []}),
            )
        self.assertIsInstance(provider, MultiModelHypothesisResearchProvider)
        self.assertEqual(
            tuple(name for name, _ in provider.providers),
            ("anthropic", "deepseek", "gemini", "grok", "ollama", "openai", "qwen"),
        )
        self.assertEqual(len(provider.providers), 7)

    def test_explicit_ensemble_contains_only_the_six_cloud_byok_providers(self):
        from unittest.mock import patch
        from engine.model_providers import (
            MultiModelHypothesisResearchProvider, hypothesis_provider_from_environment,
        )
        settings = {
            "FORESELL_OPENAI_API_KEY": "gpt-key",
            "FORESELL_OPENAI_MODEL": "gpt-test",
            "FORESELL_ANTHROPIC_API_KEY": "claude-key",
            "FORESELL_ANTHROPIC_MODEL": "claude-test",
            "FORESELL_GEMINI_API_KEY": "gemini-key",
            "FORESELL_GEMINI_MODEL": "gemini-test",
            "FORESELL_DEEPSEEK_API_KEY": "deepseek-key",
            "FORESELL_DEEPSEEK_MODEL": "deepseek-test",
            "FORESELL_QWEN_API_KEY": "qwen-key",
            "FORESELL_QWEN_MODEL": "qwen-test",
            "FORESELL_QWEN_BASE_URL": "https://dashscope.example.invalid/compatible-mode/v1",
            "FORESELL_GROK_API_KEY": "grok-key",
            "FORESELL_GROK_MODEL": "grok-test",
            "FORESELL_REASONING_PROVIDER": "ensemble",
            "FORESELL_ENSEMBLE_PROVIDERS": "openai,anthropic,gemini,deepseek,qwen,grok",
        }
        with patch.dict(os.environ, settings, clear=True):
            provider = hypothesis_provider_from_environment(
                opener=_CaptureOpener({"choices": []}),
            )
        self.assertIsInstance(provider, MultiModelHypothesisResearchProvider)
        self.assertEqual(
            tuple(name for name, _ in provider.providers),
            ("anthropic", "deepseek", "gemini", "grok", "openai", "qwen"),
        )
        self.assertEqual(len(provider.providers), 6)

    def test_provider_base_url_rejects_non_loopback_plain_http_and_credentials(self):
        with self.assertRaises(ValueError):
            OpenAICompatibleChatClient(api_key="key", model="model", base_url="http://api.example.com")
        with self.assertRaises(ValueError):
            OpenAICompatibleChatClient(
                api_key="key", model="model", base_url="https://user:pass@api.example.com",
            )




if __name__ == "__main__":
    unittest.main()
