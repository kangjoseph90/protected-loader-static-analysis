# Sanitization Policy

This repository publishes only curated documentation, generalized tooling, and sanitized summaries.

## Replaced identifiers

| Private category | Public representation |
|---|---|
| Original executable name | `sample.exe` or `the specimen` |
| Sample hashes | omitted or `<SAMPLE_HASH_REDACTED>` |
| Loader/service name | `<TARGET_LOADER>` or `the loader` |
| Remote host | `<VENDOR_SERVER>` |
| Remote URL | `https://<VENDOR_SERVER>` |
| Game/product name | `<TARGET_GAME>` |
| Proprietary protocol labels | generalized or omitted |
| Local paths and usernames | `<LOCAL_PATH>` |
| Function locations | semantic names such as `capture_screen()` |
| Per-build values | omitted |

## Entirely excluded

- executable samples and payloads;
- raw resources, overlays, dumps, and encrypted blobs;
- decrypted proprietary interface assets and resource keys;
- bulk decompilation and raw/decoded string exports;
- sample-specific decoder and anti-analysis scripts;
- Ghidra project databases;
- bundled Ghidra, Java, capa rule, cache, and virtual-environment trees;
- timestamps, randomized section names, exact addresses, mutation seeds, and device-control constants;
- credentials, session material, machine identifiers, subscription identifiers, and license identifiers.

## Permitted technical names

Standard Windows APIs, public algorithms, and operating-system structures may be retained, including X25519, HKDF-SHA256, AES-256-GCM, AES-256-CBC, SHA-256, BCrypt APIs, native thread APIs, and `_EPROCESS`.
