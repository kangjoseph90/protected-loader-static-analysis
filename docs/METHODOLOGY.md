# Methodology

## Safety constraints

The specimen was never executed. Analysis used file parsing, disassembly, decompilation, cross-reference extraction, and bounded instruction emulation with operating-system calls stubbed. No remote endpoint was contacted, and no authentication or licensing mechanism was bypassed.

## Workflow

1. Parse PE headers, mitigations, directories, sections, imports, resources, and overlay boundaries.
2. Check whether executable sections resemble compressed data or recoverable native code.
3. Recover function boundaries from exception metadata where available.
4. Build import, call, pointer, relocation, and data-reference maps.
5. Identify runtime API resolution rather than treating missing static imports as negative proof.
6. Decode only locally recoverable strings needed to classify behavior.
7. Trace payload, telemetry, update, and privileged-component dataflows across callers.
8. Separate direct evidence from inference and revise earlier hypotheses when later evidence conflicts.
9. Keep proprietary bytes, decoded assets, keys, and operational bypass detail private.

## Evidence labels

- **Confirmed:** directly supported by code flow, API use, or a complete producer-to-consumer path.
- **High:** multiple independent static indicators agree, but one semantic step remains inferred.
- **Medium:** plausible interpretation with incomplete dataflow.
- **Speculative:** hypothesis retained only as a future research question.
- **Unknown:** cannot be determined without excluded payloads or prohibited external interaction.

## Negative evidence

Absence from the import table is not treated as absence of capability when dynamic resolution exists. Likewise, a string alone does not prove a feature unless a relevant call path consumes it.

## Public reproducibility

The scripts in this repository are generic PE inspection helpers. They accept a local analyst-provided path and produce console or JSON summaries. They do not include sample-specific keys, addresses, decoder logic, or targets. Synthetic JSON under `analysis/sanitized/` demonstrates the public evidence model without reproducing the specimen.
