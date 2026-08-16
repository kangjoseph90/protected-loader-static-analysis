# Static Analysis of a Protected Commercial Game Loader

## Executive summary

The analyzed specimen was a native 64-bit Windows GUI loader targeting `<TARGET_GAME>`. Static evidence indicates that it acted as a control and delivery client rather than embedding the complete feature payload.

The loader combined:

- a browser-based authentication and subscription interface;
- runtime API resolution and build-specific obfuscation;
- an encrypted remote payload pipeline;
- privileged kernel-component communication;
- target-process preparation and injection orchestration;
- anti-debugging, anti-tamper, and virtual-machine checks;
- event-driven screen capture and remote telemetry; and
- server-directed self-update behavior.

The private analysis did not recover the final remote payload because session-derived key material required an external exchange. Consequently, the exact runtime feature set and anti-cheat-specific bypass implementation remain unknown.

## Specimen profile

The specimen was an unsigned PE32+ GUI application requiring administrative privileges. It was not compressed by a conventional packer. Its executable code remained statically recoverable, while post-link transformations removed or altered common compiler fingerprints and protected identifiers.

Publicly omitted build fingerprints include the original file name and hashes, PE timestamp, randomized section names, entry point, image addresses, mutation constants, resource keys, and exact encrypted bytes.

## Control plane

A WebView-based interface exposed authentication, account, subscription, launch, and update operations to the native host. A separate command channel used a generalized protocol identifier represented here as `vendor-ws-v1`.

Network functionality was absent from the static import table but was recovered through runtime API-registration logic. The loader used two logical channels:

1. a command channel for account, launch, window, health-check, and update operations; and
2. an HTTPS request path for resource retrieval, encrypted payload delivery, update retrieval, and telemetry upload.

The actual endpoint is redacted as `https://<VENDOR_SERVER>`.

## Encrypted payload pipeline

Static control-flow and cryptographic API usage supported the following high-level sequence:

```text
establish_session()
validate_product("<TARGET_GAME>")
download_encrypted_payload()
derive_layer_1_key_with_HKDF_SHA256()
decrypt_layer_1_with_AES_256_GCM()
derive_device_bound_layer_2_keys()
decrypt_layer_2_with_AES_256_CBC_and_MAC()
validate_payload_with_SHA_256()
handoff_to_target_process_orchestrator()
```

X25519 was used for session establishment. HKDF-SHA256 derived independent payload keys. The first layer used AES-256-GCM; the second used AES-256-CBC with a separate message-authentication key. These are standard algorithm names and are retained for research value. All proprietary labels, key bytes, session material, and derivation constants are omitted.

## Privileged component and process control

The loader requested privileges associated with driver loading and process debugging. It implemented a named-event handshake and a custom device-control protocol with an external kernel component. It also resolved Windows kernel structure and symbol names needed for process and memory operations.

The target-process path dynamically resolved native thread-context and thread-creation APIs and included remote allocation, write, context-selection, and timeout error paths. Exact device-control values, function addresses, structure offsets, and mapping steps are intentionally omitted.

The kernel component and final payload were not embedded in the published evidence. The static analysis therefore establishes the intended privileged architecture, but not the complete driver implementation or a specific anti-cheat bypass.

## Anti-analysis behavior

The specimen checked for debugger state, hardware breakpoints, heap-debug state, invalid-handle behavior, timing anomalies, suspicious modules and processes, virtualized environments, unexpected parent processes, modified call sites, executable writable stack frames, and abnormal return addresses.

These checks were tied to a structured event-reporting system. Exact check identifiers, service-specific codes, addresses, and bypass-relevant constants are excluded.

## Screen capture and telemetry

Static dataflow confirmed the following chain:

```text
capture_screen() -> build_event() -> serialize_event() -> upload_event()
```

The capture routine acquired the full virtual desktop, encoded it in memory, combined it with structured event details, and passed it to an HTTPS upload routine targeting `<VENDOR_SERVER>`. Observed triggers were event-driven rather than a periodic capture loop. The public material omits endpoint paths, protocol flags, exact trigger identifiers, and serialized bytes.

## Self-update

The update handler requested a server-generated build, polled build status, downloaded the result, replaced the current executable, and restarted it. Messages suggested that the service produced individually transformed builds. The public case study therefore removes every exact build fingerprint.

No registry or service-based auto-start persistence was proven. The observed persistence-related behavior was limited to replacing and restarting the loader itself.

## Embedded resources correction

An early hypothesis treated encrypted resource records as payload containers. Later cross-reference and offline format analysis disproved that hypothesis: they were proprietary browser-interface assets and were not part of the observed payload-decryption path.

Those resources, their decrypted HTML/CSS/JavaScript/image content, ciphertext, and recovered XOR material are excluded. Only the analytical correction is retained.

## Confidence and limitations

- **Confirmed:** direct static control-flow, decoded standard API names, cryptographic algorithm use, event capture-to-upload dataflow, self-update control flow, and privileged component communication.
- **High confidence:** roles inferred from multiple converging static call sites and data structures.
- **Unknown:** final remote payload contents, external driver implementation, exact remote wire format, and runtime-only behavior.

Static analysis cannot prove every runtime branch. No statement in this case study should be interpreted as evidence obtained by executing the specimen or contacting a remote service.
