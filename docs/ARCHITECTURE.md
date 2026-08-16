# Sanitized Architecture

The diagram uses semantic names and placeholders. It intentionally omits binary addresses, product identifiers, endpoints, keys, and device-control values.

```mermaid
flowchart TD
    A["Administrator launch"] --> B["WebView user interface"]
    B --> C["Authentication and entitlement checks"]
    C --> D["X25519 session establishment"]
    D --> E["HTTPS payload retrieval"]
    E --> F["HKDF-SHA256 key derivation"]
    F --> G["AES-256-GCM layer"]
    G --> H["AES-256-CBC plus MAC layer"]
    H --> I["SHA-256 and PE validation"]
    I --> J["Privileged component communication"]
    J --> K["Target-process orchestration"]

    A --> L["Anti-analysis checks"]
    L --> M["Structured event creation"]
    M --> N["Optional screen capture"]
    N --> O["HTTPS telemetry upload"]

    B --> P["Command channel"]
    P --> Q["Server-directed self-update"]
```

## Trust boundaries

- The loader runs with elevated local privileges.
- The remote service controls session establishment, payload delivery, and updates.
- The external kernel component is outside the evidence published here.
- Screen content can cross the local-to-remote trust boundary through telemetry.
