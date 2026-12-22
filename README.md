# sdc-cert-mediator-poc

Prototype of a certificate mediator for SDC networks (Managed Profile), developed for evaluation as part of a Master's thesis.
<!-- TODO, link master thesis here -->

> Proof of Concept. Not intended for production use.

## Structure

| Crate | Purpose |
|---|---|
| `pki-common` | Clock, keys, certificates, CSRs, CRLs, and certificate chain validation |
| `mediator-core` | Mediator decisions (`decision`, `enrollment`), audit trail (`audit`) and storage (`store`) |
| `mediator-server` | EST and administrative interfaces |
| `sim-participant` | Simulated participants |
| `fixtures` | Test certificates (manufacturer roots, enrollment certificates, admin CA) |
| `conformance` | Conformance tests |

## Build and Test

```bash
cargo build
cargo test
```

## Web Interface

The web interface is provided for demonstration and interaction purposes only. 