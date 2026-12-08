"""Domain-specific epistemic and experimental standards for hypothesis research.

Profiles guide model behaviour; they do not grant evidence or replace domain review.
Multiple disciplines may be active in one question.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any


@dataclass(frozen=True, slots=True)
class ResearchDomainProfile:
    domain_id: str
    label: str
    keywords: tuple[str, ...]
    standards: tuple[str, ...]
    evidence_requirements: tuple[str, ...]


_PROFILES = (
    ResearchDomainProfile(
        "quranic_studies", "Qur'anic studies",
        ("quran", "qur'an", "alquran", "al-quran", "tafsir", "ayah", "verse", "surah", "arabic", "quranic", "pakar islam", "ulama", "islamic scholar", "mufassir"),
        (
            "Treat the Arabic Qur'anic text as a primary textual source and preserve exact surah:ayah references.",
            "Separate Arabic text, translation, tafsir, hadith, historical context, and the researcher's interpretation as distinct source types.",
            "Do not present a modern scientific interpretation as the only meaning of a verse; record alternative tafsir and linguistic readings.",
            "Use an ayah as a traceable primary textual reference that can motivate research questions and candidate hypotheses; preserve its surah:ayah citation.",
            "Keep verse text, translation, tafsir, linguistic interpretation, operationalized hypothesis and empirical test as separately linked records.",
            "A verse may motivate a research question but does not by itself establish an empirical biological, medical, or physical mechanism.",
            "Do not attribute hadith to the Qur'an. Record collection, book/chapter and hadith identifier separately.",
        ),
        ("verified Arabic text and verse key", "named translation and translator", "named tafsir and author", "hadith provenance where applicable", "independent empirical evidence for scientific claims"),
    ),
    ResearchDomainProfile(
        "hadith_studies", "Hadith studies and criticism",
        ("hadith", "hadis", "ilmu hadis", "ulumul hadis", "muhaddith", "muhadditsin",
         "sanad", "isnad", "matan", "matn", "rijal", "jarh wa ta'dil", "takhrij",
         "sahih al-bukhari", "sahih muslim", "bukhari", "muslim", "abudawud",
         "tirmidhi", "nasai", "ibnmajah", "sunan", "musnad"),
        (
            "Preserve collection, book, chapter, hadith number, stable URN/ID, narrator chain and exact text when supplied.",
            "Record each grading with its named grader and source; never collapse multiple graders into one unqualified authenticity label.",
            "Distinguish marfu', mawquf and maqtu' reports, sanad criticism, matn criticism, variant narrations and commentary.",
            "Do not infer that a hadith is authentic solely because it appears in a search result or database.",
            "Keep hadith text, takhrij, sharh, juristic inference and modern empirical hypotheses as separate evidence objects.",
        ),
        ("primary collection and stable hadith identifier", "full isnad where available", "named grader and grading reference", "variant narrations", "named sharh/commentary and edition", "independent empirical evidence for scientific claims"),
    ),
    ResearchDomainProfile(
        "islamic_scholarship", "Islamic scholarship, tafsir and jurisprudence",
        ("islamic scholar", "islamic scholars", "pakar islam", "ulama", "fuqaha", "mufassir", "tafsir",
         "fatwa", "fatwa", "fiqh", "usul fiqh", "maqasid", "maqashid", "ijtihad",
         "ikhtilaf", "madzhab", "mazhab", "syarah", "sharh", "kitab kuning"),
        (
            "Attribute each interpretation to a named scholar and a specific work, edition, volume and page/section when available.",
            "Separate primary text, translation, tafsir, hadith commentary, fatwa, legal school doctrine and the researcher's synthesis.",
            "Map recognized disagreement and historical context; do not present one scholar's position as universal consensus.",
            "Record the scholar's discipline, method, period and relevant qualifications without inferring authority from popularity.",
            "A juristic or theological opinion may motivate a research question but is not empirical validation of a physical, biological or clinical claim.",
            "Never fabricate quotations, page numbers, consensus, authenticity grades or scholarly positions; mark metadata-only records as not full-text verified.",
        ),
        ("named scholar and work", "edition/translator/volume/page locator", "school/method and historical context", "contrary views where relevant", "independent empirical evidence for scientific claims"),
    ),
    ResearchDomainProfile(
        "computer_science", "Computer science",
        ("computer science", "ilmu komputer", "komputer", "software", "algorithm", "complexity", "compiler", "programming", "distributed", "database", "cryptography", "machine learning", "neural network", "agent", "formal verification", "security", "protocol"),
        (
            "State the computational model, input-size assumptions, invariants, and threat model.",
            "Compare against explicit baselines and prior algorithms; include asymptotic and measured complexity separately.",
            "Use property-based, differential, adversarial and regression tests where appropriate.",
            "For formal claims provide machine-checkable proofs or certificates; benchmark performance claims on disclosed hardware and datasets.",
        ),
        ("reproducible source code and version", "benchmark dataset and split", "baseline implementations", "test logs or formal proof artifact"),
    ),
    ResearchDomainProfile(
        "pharmacy", "Pharmacy and pharmaceutical sciences",
        ("pharmacy", "farmasi", "obat", "pharmaceutical", "drug", "medicine", "medicinal", "pharmacology", "pharmacokinetic", "pharmacodynamic", "dose", "formulation", "bioavailability", "toxicity", "adverse event", "drug interaction", "herbal", "honey", "madu", "black seed", "nigella"),
        (
            "Separate identity, purity, formulation, route, dose, exposure, pharmacokinetics, pharmacodynamics, efficacy, toxicity, and clinical outcomes.",
            "Never infer clinical efficacy from in-vitro, animal, docking, mechanistic, traditional-use, or computational evidence alone.",
            "Require appropriate controls, dose-response, replication, prespecified endpoints, adverse-event reporting, and translational justification.",
            "Do not recommend patient treatment or dosing; flag clinical, regulatory, ethics and safety review requirements.",
            "Treat drug-target predictions and docking scores as hypotheses, not validated binding or therapeutic effects.",
        ),
        ("PubChem/authoritative chemical identity", "assay protocol and controls", "preclinical model and species", "PK/PD and toxicity evidence", "registered clinical trial and results where relevant", "regulatory status"),
    ),
    ResearchDomainProfile(
        "physics", "Physics",
        ("physics", "fisika", "quantum", "relativity", "mechanics", "thermodynamic", "electromagnetic", "electromagnetism", "optics", "fluid", "plasma", "particle", "cosmology", "astrophysics", "gravity", "wave", "energy", "momentum"),
        (
            "Declare the physical system, reference frame, boundary and initial conditions, and regime of validity.",
            "Check dimensional homogeneity, conservation laws, symmetries and limiting cases before interpreting numerical output.",
            "Propagate measurement uncertainty and distinguish numerical truncation error from experimental uncertainty.",
            "Compare analytical solutions, independent numerical solvers and measured data when available.",
            "Do not call a simulated result a physical observation.",
        ),
        ("traceable constants and units", "measurement provenance and uncertainty", "boundary/initial conditions", "independent solver or analytical benchmark", "instrument calibration for empirical claims"),
    ),
    ResearchDomainProfile(
        "biology", "Biology and life sciences",
        ("biology", "biologi", "biological", "organism", "microorganism", "microbe", "bacteria", "virus", "gene", "genome", "protein", "enzyme", "cell", "organ", "tissue", "ecology", "evolution", "dna", "rna"),
        (
            "Specify organism, strain, tissue/cell type, biological context, sample size and experimental unit.",
            "Distinguish sequence association, expression, biochemical activity, mechanism, phenotype and organism-level effect.",
            "Account for batch effects, biological replicates, contamination, confounding and multiple testing.",
            "Computational annotations and homology are candidate evidence; functional claims require appropriate experiments.",
        ),
        ("organism/strain and accession identifiers", "raw sequence or assay data", "biological replicate structure", "controls and protocol", "independent functional validation"),
    ),
    ResearchDomainProfile(
        "chemistry", "Chemistry",
        ("chemistry", "kimia", "chemical", "molecule", "reaction", "compound", "catalyst", "stoichiometry", "synthesis", "solvent", "spectroscopy", "electrochemistry", "material", "materials science"),
        (
            "Balance reactions and verify atom, charge and mass conservation.",
            "Declare temperature, pressure, solvent, concentration, catalyst, purity and reaction conditions.",
            "Separate calculated properties, predicted reactivity and experimentally measured spectra/yields.",
            "Report uncertainty, calibration, selectivity and competing reaction pathways.",
        ),
        ("compound identity and structure", "reaction equation and conditions", "analytical characterization", "yield/purity and uncertainty", "safety and waste controls"),
    ),
    ResearchDomainProfile(
        "mathematics", "Mathematics",
        ("math", "matematika", "mathematics", "theorem", "proof", "conjecture", "algebra", "calculus", "number theory", "topology", "geometry", "fibonacci", "prime", "equation"),
        (
            "Distinguish conjecture, numerical evidence, proof sketch, formal proof and machine-checked proof.",
            "State definitions, assumptions, quantifiers and domains precisely.",
            "Use exact arithmetic where feasible and independently verify proof certificates.",
            "Counterexamples disprove universal claims; finite testing never proves them.",
        ),
        ("formal statement and assumptions", "proof or counterexample", "proof checker and version", "independent certificate verification"),
    ),
    ResearchDomainProfile(
        "environment", "Environmental and Earth sciences",
        ("environment", "lingkungan", "air", "water", "climate", "ecosystem", "soil", "ocean", "river", "pollution", "hydrology", "weather", "geology", "biodiversity"),
        (
            "Record location, spatial/temporal resolution, sampling design, detection limits and environmental covariates.",
            "Separate correlation, causal attribution, model projection and direct observation.",
            "Account for seasonality, spatial autocorrelation, missingness and measurement uncertainty.",
        ),
        ("geospatial and timestamp provenance", "sampling protocol", "sensor calibration and detection limits", "uncertainty and confounders"),
    ),
    ResearchDomainProfile(
        "statistics", "Statistics, probability and biostatistics",
        ("statistics", "statistic", "statistical", "statistically", "statistika", "statistik",
         "biostatistics", "biostatistika", "probability", "probabilitas", "bayesian",
         "regression", "regresi", "anova", "hypothesis test", "uji hipotesis",
         "confidence interval", "interval kepercayaan", "p-value", "survival analysis",
         "time series", "deret waktu", "sampling", "causal inference", "inferensi kausal",
         "meta-analysis", "meta analisis"),
        (
            "Specify estimand, sampling frame, independent experimental unit, sample size and missing-data policy.",
            "Distinguish descriptive estimates, sampling uncertainty, model uncertainty and causal identification.",
            "State distributional assumptions, model diagnostics, multiple-testing corrections and interval construction.",
            "Report effect sizes and uncertainty; do not interpret a p-value as the probability a hypothesis is true.",
            "For observational data, identify confounding, selection bias, measurement error and sensitivity analyses.",
        ),
        ("raw data and codebook", "study design and sampling scheme", "prespecified estimand and analysis plan",
         "effect sizes and uncertainty intervals", "model diagnostics and sensitivity analysis"),
    ),
    ResearchDomainProfile(
        "medicine", "Medicine, biomedical and clinical sciences",
        ("medicine", "medical", "medis", "medis klinis", "kedokteran", "klinik", "clinical",
         "clinically", "patient", "pasien", "disease", "penyakit", "diagnosis", "prognosis",
         "epidemiology", "epidemiologi", "pathology", "patologi", "surgery", "bedah",
         "medical imaging", "radiology", "radiologi", "public health", "kesehatan masyarakat",
         "clinical trial", "uji klinis", "randomized trial", "diagnostic test", "tes diagnostik"),
        (
            "Distinguish preclinical, observational, diagnostic, interventional and clinical-outcome evidence.",
            "Specify population, eligibility criteria, comparator, intervention/exposure, outcomes and follow-up.",
            "Assess bias, confounding, randomization, blinding, missing outcomes, harms and external validity.",
            "Do not infer individual treatment benefit or safety from computational predictions or aggregate associations.",
            "Clinical claims require appropriate human evidence, ethics oversight, trial registration and independent replication.",
        ),
        ("population and eligibility criteria", "protocol and comparator", "prespecified outcomes and follow-up",
         "effect estimates with uncertainty", "harms/adverse-event data", "ethics and trial registration"),
    ),
    ResearchDomainProfile(
        "materials_science", "Materials science and engineering",
        ("materials science", "ilmu material", "material science", "materials engineering",
         "nanomaterial", "nanotechnology", "nanoteknologi", "polymer", "polimer",
         "ceramic", "keramik", "semiconductor", "semikonduktor", "composite", "komposit",
         "corrosion", "korosi", "battery material", "bahan baterai", "crystal structure"),
        (
            "Specify composition, phase, processing history, microstructure and boundary conditions.",
            "Separate simulated structure/property predictions from measured characterization.",
            "Report instrument calibration, sample preparation, replicates and uncertainty.",
            "Check stability, degradation, manufacturability and environmental/occupational safety.",
        ),
        ("composition and synthesis protocol", "phase/microstructure characterization",
         "instrument calibration", "replicates and uncertainty", "stability and safety data"),
    ),
    ResearchDomainProfile(
        "astronomy", "Astronomy and space science",
        ("astronomy", "astronomi", "astronomical", "planet", "exoplanet", "star", "galaxy", "cosmos", "telescope", "orbit", "lunar", "moon", "solar", "astrophysics"),
        (
            "Use source catalogue identifiers, coordinate frames, epochs, units and uncertainty.",
            "Separate detections, candidates, confirmed objects and model-derived parameters.",
            "Check selection effects, instrument sensitivity and independent observations.",
        ),
        ("catalogue/source identifier", "coordinate frame and epoch", "instrument and observation metadata", "uncertainty and confirmation status"),
    ),
)


_DOMAIN_METHODS = {
    # These identifiers are checked against ExperimentRunner's executable registry
    # in tests/test_research_domains.py. A profile must never advertise a dead method.
    "quranic_studies": ("quran.arabic_text_statistics.v1",),
    "hadith_studies": ("hadith.isnad_structure_audit.v1",),
    "computer_science": (
        "cs.dijkstra_shortest_path.v1",
        "cs.topological_sort.v1",
        "cs.strongly_connected_components.v1",
    ),
    "pharmacy": ("pharmacy.one_compartment_iv_bolus.v1",),
    "physics": (
        "physics.ideal_gas_law.v1",
        "physics.newton_second_law.v1",
        "physics.scalar_ode.rk4.v1",
    ),
    "biology": (
        "biology.exponential_growth.v1",
        "biology.logistic_growth.v1",
        "bioinformatics.dna_sequence_qc.v1",
        "bioinformatics.translate_cds.v1",
    ),
    "chemistry": (
        "chemistry.molarity.v1",
        "chemistry.dilution.v1",
        "chemistry.balance_reaction.v1",
    ),
    "mathematics": (
        "math.exact_rational.v1",
        "math.decimal.high_precision.v1",
        "math.matrix_multiply.v1",
        "math.solve_linear_system.v1",
        "math.rational_matrix_multiply.v1",
        "math.rational_determinant.v1",
        "math.rational_solve_linear_system.v1",
        "math.rational_inverse.v1",
        "math.rational_rank.v1",
        "math.decimal_matrix_multiply.v1",
        "math.decimal_solve_linear_system.v1",
        "math.polynomial.derivative.v1",
        "math.polynomial.antiderivative.v1",
        "math.proof.polynomial_identity.v1",
        "math.proof.verify_certificate.v1",
        "math.proof.lean4_mathlib.v1",
        "pbe.apply.v1",
        "pbe.synthesize.v1",
    ),
    "environment": ("environment.water_balance.v1",),
    "statistics": (
        "statistics.descriptive.v1",
        "statistics.linear_regression_ols.v1",
        "statistics.permutation_mean_difference.v1",
        "statistics.random_effects_meta_analysis_dl.v1",
    ),
    "medicine": (
        "clinical.diagnostic_accuracy_2x2.v1",
        "clinical.binary_outcome_effect.v1",
        "clinical.fisher_exact_2x2.v1",
    ),
}


def identify_research_domains(question: str, scope: str = "") -> tuple[str, ...]:
    """Identify matching disciplines without substring false positives."""
    if type(question) is not str or type(scope) is not str:
        raise TypeError("question and scope must be strings")
    text = " ".join((question + " " + scope).casefold().split())
    matches = []
    for profile in _PROFILES:
        for keyword in profile.keywords:
            normalized = " ".join(keyword.casefold().split())
            phrase = r"\s+".join(re.escape(part) for part in normalized.split())
            pattern = r"(?<!\w)" + phrase + r"(?!\w)"
            if re.search(pattern, text, flags=re.UNICODE):
                matches.append(profile.domain_id)
                break
    return tuple(matches or ("general_science",))


def research_domain_context(question: str, scope: str = "") -> dict[str, Any]:
    selected = set(identify_research_domains(question, scope))
    profiles = [profile for profile in _PROFILES if profile.domain_id in selected]
    return {
        "schema": "FORESELL-RESEARCH-DOMAIN-PROFILES-1",
        "domains": [
            {
                "domain_id": profile.domain_id,
                "label": profile.label,
                "standards": list(profile.standards),
                "evidence_requirements": list(profile.evidence_requirements),
                "method_ids": list(_DOMAIN_METHODS.get(profile.domain_id, ())),
            }
            for profile in profiles
        ],
        "cross_domain_rule": (
            "For multidisciplinary questions, satisfy every applicable profile; do not collapse "
            "textual, formal, computational, preclinical, clinical, and empirical evidence levels."
        ),
    }


def domain_system_instructions(context: Any) -> str:
    if type(context) is not dict or context.get("schema") != "FORESELL-RESEARCH-DOMAIN-PROFILES-1":
        return ""
    sections = []
    for profile in context.get("domains", []):
        if type(profile) is not dict:
            continue
        label = str(profile.get("label", "Research domain"))[:120]
        standards = profile.get("standards", [])
        evidence = profile.get("evidence_requirements", [])
        if type(standards) is not list or type(evidence) is not list:
            continue
        sections.append(
            label + " standards: " + " ".join(str(item)[:700] for item in standards[:12])
            + " Evidence requirements: " + "; ".join(str(item)[:300] for item in evidence[:12])
        )
    if not sections:
        return ""
    return (
        "DOMAIN-SPECIFIC EPISTEMIC CONTRACT. Apply all relevant rules below. "
        + " ".join(sections)
        + " Do not mark a hypothesis empirically confirmed from model output, abstracts, "
        "predictions, or simulations alone."
    )
