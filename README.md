# Protected Loader Static Analysis

This repository presents a vendor-neutral static-analysis case study of a protected commercial game loader. It contains research documentation, aggregate observations, generalized PE-analysis helpers, and sanitized JSON summaries.

No original specimen, proprietary payload, or recovered asset is distributed.

## Research and safety statement

- The specimen was analyzed for defensive security research and education.
- The specimen was never executed, including in Wine or an emulator.
- No remote infrastructure was contacted or probed.
- No authentication, licensing, subscription, or anti-analysis control was bypassed.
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

Install the Python dependencies with:

```bash
python -m pip install -r requirements.txt
```

The helpers accept an analyst-supplied local PE path. They never execute the input and contain no network functionality. The full static-analysis workflow is documented in [Methodology](docs/METHODOLOGY.md).

## License

Newly authored documentation, scripts, and synthetic data in this repository are available under the [MIT License](LICENSE). No rights are asserted over the omitted specimen, upstream tools, or third-party assets.
