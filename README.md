# Vendor-Neutral Static Analysis Case Study

This repository is a sanitized, vendor-neutral case study of a protected commercial game-loader specimen. It contains newly authored documentation, aggregate observations, generalized static-analysis helpers, and synthetic JSON summaries only.

It does **not** contain the original specimen, executable or decrypted payloads, recovered user-interface assets, service endpoints, credentials, per-user identifiers, sample hashes, binary-specific addresses, keys, or operational bypass material.

## Research and safety statement

- The specimen was analyzed for defensive security research and education.
- The specimen was never executed, including in Wine or an emulator.
- No remote infrastructure was contacted or probed.
- No authentication, licensing, subscription, or anti-analysis control was bypassed.
- No original binary, proprietary payload, decrypted asset, or key is distributed.
- User-identifying and service-operator-identifying information was intentionally removed.
- Findings describe static evidence and do not endorse unauthorized software use.

## Contents

- [Case study](docs/CASE-STUDY.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Methodology](docs/METHODOLOGY.md)
- [Sanitization policy](docs/SANITIZATION.md)
- [Synthetic analysis summaries](analysis/sanitized/)
- [General PE-analysis helpers](scripts/)

## Reproducibility boundary

The original specimen and all sample-derived raw evidence remain private. The public JSON files are redacted aggregate summaries, not byte-for-byte exports. They support review of the reasoning model and methodology, but cannot reproduce the proprietary specimen or its payload.

## Tooling

The private analysis used a PE parser, Capstone, Ghidra 11.3.2, Python 3, and a Java 21 runtime. Tool distributions are not vendored here. Obtain Ghidra and Java from their official publishers, then install the Python helpers with:

```bash
python -m pip install -r requirements.txt
```

The scripts accept an analyst-supplied local PE path. They never execute the input and contain no network functionality.

## License

Newly authored documentation, scripts, and synthetic data in this repository are available under the [MIT License](LICENSE). No rights are asserted over the omitted specimen, upstream tools, or third-party assets.

## Suggested hosting metadata

- Repository name: `protected-loader-static-analysis`
- Description: `Vendor-neutral static-analysis case study and generalized PE research helpers.`
- Topics: `static-analysis`, `windows-pe`, `reverse-engineering`, `security-research`

Do not add the private vendor, service, endpoint, target product, or specimen name to the repository name, description, topics, release notes, or social preview.
