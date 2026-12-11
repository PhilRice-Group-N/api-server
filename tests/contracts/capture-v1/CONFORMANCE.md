# Capture v1 conformance

`tests/test_capture_contract_conformance.py` replays all 19 examples against the live routes on SQLite and PostgreSQL when available. Each success body validates against its Pydantic response model. The test compares complete object shapes and stable values. Generated UUIDs, RFC 3339 timestamps, request IDs, and opaque pagination cursors are checked for type or syntax instead of literal equality. The outer error `message` is illustrative; error codes and details are compared.

Pair requests use deterministic synthetic PNG and manifest bytes. The replay test checks `qc_engine: "fixture"`, `genuine: false`, and a status other than `passed`. Missing-token and wrong-role cases send incomplete multipart input to prove auth runs before body validation.

This suite remains proposed and does not constitute Gate 0 approval or a frozen wire contract.
