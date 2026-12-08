"""Deterministic OpenAI-compatible test server for the full Research API path.

This server is CI-only. It returns structured model outputs while the real Research
Core, artifact store, Graph Memory and isolated experiment runner execute unchanged.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/v1/chat/completions":
            self.send_error(404)
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 2 * 1024 * 1024:
                raise ValueError("invalid request size")
            body = json.loads(self.rfile.read(size))
            messages = body["messages"]
            system = messages[0]["content"]
            prompt = json.loads(messages[1]["content"])

            if "Propose 2 to 5 meaningfully competing" in system:
                result = {
                    "hypotheses": [
                        {
                            "title": "Arithmetic mean equals two",
                            "statement": "The arithmetic mean of 1, 2 and 3 equals 2.",
                            "rationale": "The finite vector has an exact, directly computable mean.",
                            "predictions": ["The registered descriptive method reports mean 2."],
                            "falsification_conditions": ["The computed mean is not 2."],
                            "source_ids": [],
                        },
                        {
                            "title": "Arithmetic mean equals three",
                            "statement": "The arithmetic mean of 1, 2 and 3 equals 3.",
                            "rationale": "This is a competing numerical claim that the same calculation can falsify.",
                            "predictions": ["The registered descriptive method reports mean 3."],
                            "falsification_conditions": ["The computed mean is not 3."],
                            "source_ids": [],
                        },
                    ]
                }
            elif "Design only experiments using method identifiers" in system:
                hypothesis_ids = [item["hypothesis_id"] for item in prompt["hypotheses"]]
                result = {
                    "plans": [{
                        "name": "Compute finite-vector descriptive statistics",
                        "method": "statistics.descriptive.v1",
                        "input_payload_json": '{"values":[1,2,3]}',
                        "parameters_json": "{}",
                        "hypothesis_ids": hypothesis_ids,
                        "seed": None,
                        "rationale": "A deterministic registered calculation directly tests both numerical claims.",
                    }]
                }
            elif "Assess every active hypothesis exactly once" in system:
                observation_ids = [item["observation_id"] for item in prompt["observations"]]
                result = {
                    "assessments": [
                        {
                            "hypothesis_id": item["hypothesis_id"],
                            "status": (
                                "supported_by_computation"
                                if "equals 2" in item["statement"]
                                else "contradicted_by_computation"
                            ),
                            "rationale": "The successful registered calculation reports arithmetic mean 2.",
                            "confidence": 1.0,
                            "observation_ids": observation_ids,
                        }
                        for item in prompt["hypotheses"]
                    ]
                }
            elif "Critique every hypothesis" in system:
                result = {
                    "critiques": [
                        {
                            "hypothesis_id": item["hypothesis_id"],
                            "weaknesses": ["The conclusion is limited to the supplied finite vector."],
                            "alternative_explanations": ["A different input vector would produce a different mean."],
                            "discriminating_tests": ["Recompute from an independently supplied vector."],
                        }
                        for item in prompt["hypotheses"]
                    ]
                }
            elif "Revise or narrow the hypotheses" in system:
                result = {"hypotheses": []}
            else:
                raise ValueError("unrecognized structured research task")

            encoded = json.dumps(
                {"choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": json.dumps(result, separators=(",", ":"))}}]},
                separators=(",", ":"),
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
        except Exception as exc:
            self.send_error(400, str(exc))

    def log_message(self, _format, *_args):
        return


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 18080), Handler).serve_forever()
