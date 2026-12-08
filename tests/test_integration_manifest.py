from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_manifest_describes_the_durable_asynchronous_research_api():
    manifest = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    integration = manifest["integration"]
    research_api = integration["research_api"]

    assert research_api == {
        "method": "POST",
        "path": "/v1/research",
        "status_path": "/v1/research/{job_id}",
        "cancel_method": "DELETE",
        "execution": "durable_asynchronous",
        "job_store": "/var/lib/forsell/jobs",
        "max_request_bytes": 65_536,
        "max_response_bytes": 8 * 1024 * 1024,
        "timeout_seconds": 900,
        "max_concurrent_jobs": 2,
        "max_pending_jobs": 256,
        "max_stored_jobs": 10_000,
        "terminal_job_retention_days": 30,
        "restart_policy": {
            "queued": "resume",
            "running": "mark_failed_interrupted",
        },
        "max_iterations": {"minimum": 1, "maximum": 8},
        "literature_acquisition_default": True,
        "research_execution_boundary": {
            "registered_computational_methods": {
                "executor": "engine.experiment_runner.ExperimentRunner",
                "worker": "engine.isolated_worker.run_isolated_method",
                "isolation": "Linux subprocess with resource limits, Landlock filesystem-write confinement, no_new_privs and seccomp syscall policy",
                "host_read_scope": "host-readable filesystem; this boundary is not a confidentiality boundary against host data",
                "aSelf_tcb_attested": False,
                "qemu_guest": False,
            },
            "lean_math_proof": {
                "executor": "engine.exact_math.Lean4MathlibBackend via engine.lean_process_supervisor",
                "execution_location": "host-managed child process",
                "isolation": False,
                "aSelf_tcb_attested": False,
                "qemu_guest": False,
                "kernel_enforced_sandbox": False,
            },
            "lane_p_adapter": {
                "module": "engine.lane_p.LanePExecutor",
                "requires_external_tcb": True,
                "called_by_experiment_runner_or_research_api": False,
                "runtime_status": "NOT_YET_ACCEPTED_ON_TARGET_KERNEL",
            },
            "bedrock_guest": {
                "guest_capabilities": ["ping"],
                "research_job_executes_in_guest": False,
                "lean_or_mathlib_installed_in_guest": False,
            },
        },
        "obsidian_publication": {
            "enabled_for_hypothesis_cli_and_research_api": True,
            "default_directory": "<artifact-dir>/obsidian-vault",
            "override_environment_variable": "FORESELL_OBSIDIAN_VAULT_DIR",
            "override_cli_argument": "--obsidian-vault",
            "graph_memory": "same Research Core GraphMemory instance and database",
            "hypothesis_note_pattern": "hypotheses/<run-id>.md",
            "mathematical_research_note": "separate polynomial-research Markdown note",
            "failure_policy": "research_run_fails_if_note_publication_fails",
        },
        "literature_sources": ["OpenAlex","Europe PMC","arXiv","ClinicalTrials.gov","PubChem compound identity lookup when a compound: or drug: identifier is supplied","Quran Foundation Search and Content API when QF credentials are configured","Sunnah.com exact-reference lookup when SUNNAH_COM_API_KEY is configured","forSell Islamic Scholarship bibliography catalogue"],
        "reasoning_provider_modes": {
            "single": [
                "openai", "anthropic", "deepseek", "gemini", "qwen", "grok",
            ],
            "ensemble": {
                "environment_variable": "FORESELL_ENSEMBLE_PROVIDERS",
                "default_members": ["openai", "anthropic", "gemini", "deepseek", "qwen", "grok"],
                "minimum_members": 2,
                "maximum_members": 6,
                "failure_policy": "fail_closed_if_any_configured_provider_fails",
                "assessment_disagreement": "inconclusive",
                "agreement_is_evidence": False,
            },
        },
        "registered_domain_methods": {
            "clinical": [
                "clinical.diagnostic_accuracy_2x2.v1",
                "clinical.fisher_exact_2x2.v1",
                "clinical.binary_outcome_effect.v1",
            ],
            "pharmacy": [
                "pharmacy.one_compartment_iv_bolus.v1",
                "chemistry.molarity.v1",
                "chemistry.dilution.v1",
            ],
            "biology": [
                "biology.exponential_growth.v1",
                "biology.logistic_growth.v1",
                "bioinformatics.dna_sequence_qc.v1",
                "bioinformatics.translate_cds.v1",
            ],
            "physics": [
                "physics.ideal_gas_law.v1",
                "physics.newton_second_law.v1",
                "physics.scalar_ode.rk4.v1",
            ],
            "mathematics": [
                "math.exact_rational.v1", "math.decimal.high_precision.v1",
                "math.rational_matrix_multiply.v1", "math.rational_determinant.v1",
                "math.rational_solve_linear_system.v1", "math.rational_inverse.v1",
                "math.rational_rank.v1", "math.polynomial.derivative.v1",
                "math.polynomial.antiderivative.v1", "math.proof.polynomial_identity.v1",
                "math.proof.verify_certificate.v1", "math.proof.lean4_mathlib.v1",
                "math.decimal_matrix_multiply.v1", "math.decimal_solve_linear_system.v1",
                "science.quantity.evaluate.v1",
            ],
            "chemistry": [
                "chemistry.balance_reaction.v1", "chemistry.molarity.v1", "chemistry.dilution.v1",
            ],
            "statistics": [
                "statistics.descriptive.v1", "statistics.linear_regression_ols.v1",
                "statistics.permutation_mean_difference.v1",
                "statistics.random_effects_meta_analysis_dl.v1",
            ],
            "computer_science": [
                "cs.dijkstra_shortest_path.v1",
                "cs.topological_sort.v1",
                "cs.strongly_connected_components.v1",
                "pbe.synthesize.v1",
            ],
            "islamic_text_research": [
                "Quran Foundation ayah/tafsir/hadith adapters",
                "Sunnah.com exact-reference hadith adapter",
                "attributed scholarly bibliography and opinion records",
            ],
        },
        "polynomial_conjecture": {
            "request_schema": "FORESELL-POLYNOMIAL-CONJECTURE-REQUEST-1",
            "request_max_bytes": 32768,
            "max_examples_per_split": 128,
            "max_expression_depth": 64,
            "max_expression_nodes": 256,
            "max_cegis_iterations": 8,
            "max_counterexample_evaluations": 250000,
            "numeric_domain": "Q",
            "accepted_specification_grammar": [
                "field", "integer_const", "add", "sub", "mul", "neg",
            ],
            "execution_order": [
                "provider_backed_hypothesis_research",
                "bounded_pbe_synthesis",
                "held_out_validation",
                "exact_rational_counterexample_search",
                "exact_polynomial_identity_normalization",
                "Lean_4_Mathlib_kernel_check",
                "research_delta_report",
            ],
            "proof_acceptance": "exact_normalization_and_no_Lean_rejection",
            "research_delta_categories": [
                "NEW", "CHANGED", "UNCHANGED", "NOT_PROVEN", "RETRACTED",
            ],
            "limitations": [
                "proves equivalence only to the supplied symbolic specification over Q",
                "finite observations do not establish universal equivalence",
                "does not prove empirical or real-world claims",
                "Lean process is process-supervised, not kernel-sandboxed by aSelf",
            ],
        },
    }
    assert "one API instance" in integration["api_limitation"]
    assert "distributed scheduling" in integration["api_limitation"]


def test_manifest_domain_methods_are_present_in_the_execution_registry():
    manifest = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    declared = manifest["integration"]["research_api"]["registered_domain_methods"]

    from engine.experiment_runner import _default_method_registry

    executable = _default_method_registry()
    non_executable_adapters = {
        "Quran Foundation ayah/tafsir/hadith adapters",
        "Sunnah.com exact-reference hadith adapter",
        "attributed scholarly bibliography and opinion records",
    }
    declared_methods = {
        method
        for methods in declared.values()
        for method in methods
        if method not in non_executable_adapters
    }
    missing = sorted(method for method in declared_methods if method not in executable)
    assert not missing, "manifest declares methods absent from runtime registry: " + repr(missing)
    assert all(callable(executable[method]) for method in declared_methods)


def test_api_documentation_exposes_durable_job_lifecycle():
    readme = (ROOT / "api" / "README.md").read_text(encoding="utf-8")

    assert "POST /v1/research" in readme
    assert "/v1/research/{job_id}" in readme
    assert "| GET | /v1/research/{job_id} |" in readme
    assert "| DELETE | /v1/research/{job_id} |" in readme
    assert "HTTP 202" in readme
    assert "256 queued/running jobs" in readme
    assert "30 days" in readme
    assert "INTERUPTED_BY_RESTART" not in readme
    assert "INTERRUPTED_BY_RESTART" in readme
    assert "distributed scheduler" in readme
