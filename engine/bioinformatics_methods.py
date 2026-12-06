"""Bounded standard-genetic-code translation for DNA coding sequences."""
from __future__ import annotations

from typing import Any


class BioinformaticsMethodError(ValueError):
    """Invalid coding sequence or translation contract."""


_MAX_SEQUENCE_LENGTH = 300_000
_STOP_CODONS = frozenset({"TAA", "TAG", "TGA"})
_CODON_TABLE = {
    "TTT": "F", "TTC": "F", "TTA": "L", "TTG": "L",
    "TCT": "S", "TCC": "S", "TCA": "S", "TCG": "S",
    "TAT": "Y", "TAC": "Y", "TAA": "*", "TAG": "*",
    "TGT": "C", "TGC": "C", "TGA": "*", "TGG": "W",
    "CTT": "L", "CTC": "L", "CTA": "L", "CTG": "L",
    "CCT": "P", "CCC": "P", "CCA": "P", "CCG": "P",
    "CAT": "H", "CAC": "H", "CAA": "Q", "CAG": "Q",
    "CGT": "R", "CGC": "R", "CGA": "R", "CGG": "R",
    "ATT": "I", "ATC": "I", "ATA": "I", "ATG": "M",
    "ACT": "T", "ACC": "T", "ACA": "T", "ACG": "T",
    "AAT": "N", "AAC": "N", "AAA": "K", "AAG": "K",
    "AGT": "S", "AGC": "S", "AGA": "R", "AGG": "R",
    "GTT": "V", "GTC": "V", "GTA": "V", "GTG": "V",
    "GCT": "A", "GCC": "A", "GCA": "A", "GCG": "A",
    "GAT": "D", "GAC": "D", "GAA": "E", "GAG": "E",
    "GGT": "G", "GGC": "G", "GGA": "G", "GGG": "G",
}


def translate_cds(payload: Any) -> dict[str, Any]:
    """Translate a bounded DNA coding sequence using NCBI's standard code (table 1)."""
    required = {"sequence"}
    optional = {"frame", "require_start", "require_terminal_stop"}
    if (type(payload) is not dict or not required <= set(payload)
            or set(payload) - required - optional):
        raise BioinformaticsMethodError(
            "CDS translation input requires sequence and optional frame/start/stop settings"
        )
    sequence = payload["sequence"]
    if type(sequence) is not str or not 1 <= len(sequence) <= _MAX_SEQUENCE_LENGTH:
        raise BioinformaticsMethodError("DNA sequence must contain 1 to 300000 bases")
    sequence = sequence.upper()
    if any(base not in "ACGT" for base in sequence):
        raise BioinformaticsMethodError(
            "ambiguous bases and non-DNA characters must be resolved before CDS translation"
        )
    frame = payload.get("frame", 0)
    require_start = payload.get("require_start", True)
    require_terminal_stop = payload.get("require_terminal_stop", True)
    if type(frame) is not int or frame not in (0, 1, 2):
        raise BioinformaticsMethodError("reading frame must be 0, 1 or 2")
    if type(require_start) is not bool or type(require_terminal_stop) is not bool:
        raise BioinformaticsMethodError("start and stop requirements must be booleans")

    coding_sequence = sequence[frame:]
    if not coding_sequence or len(coding_sequence) % 3:
        raise BioinformaticsMethodError("selected reading frame must contain complete codons")
    codons = tuple(
        coding_sequence[index:index + 3]
        for index in range(0, len(coding_sequence), 3)
    )
    if require_start and codons[0] != "ATG":
        raise BioinformaticsMethodError("coding sequence does not begin with the required ATG start codon")
    terminal_stop = codons[-1] in _STOP_CODONS
    if require_terminal_stop and not terminal_stop:
        raise BioinformaticsMethodError("coding sequence does not end with a standard stop codon")
    translated_codons = codons[:-1] if terminal_stop else codons
    protein = []
    for index, codon in enumerate(translated_codons):
        amino_acid = _CODON_TABLE[codon]
        if amino_acid == "*":
            raise BioinformaticsMethodError(
                "coding sequence contains an internal in-frame stop codon at codon "
                + str(index + 1)
            )
        protein.append(amino_acid)

    return {
        "method": "bioinformatics.translate_cds.v1",
        "genetic_code": 1,
        "reading_frame": frame,
        "nucleotide_count": len(coding_sequence),
        "codon_count": len(codons),
        "protein_sequence": "".join(protein),
        "protein_length": len(protein),
        "terminal_stop_codon": codons[-1] if terminal_stop else None,
        "translation_scope": (
            "standard nuclear genetic code; strict A/C/G/T coding sequence; "
            "no variant calling, splice inference, organelle code or protein-function prediction"
        ),
    }


def _translate_method(inputs: tuple[Any, ...], parameters: dict[str, Any], seed: int | None):
    del parameters, seed
    if len(inputs) != 1:
        raise BioinformaticsMethodError("CDS translation requires one input artifact")
    return translate_cds(inputs[0])


def registered_bioinformatics_methods():
    """Return the fixed application-owned bioinformatics method registry."""
    return {"bioinformatics.translate_cds.v1": _translate_method}
