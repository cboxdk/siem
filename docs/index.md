---
title: Overview
weight: 1
description: A zero-dependency PHP SIEM formatting core — one normalized security event, five formatters for the schemas real SIEMs ingest.
---

# cboxdk/siem

`cboxdk/siem` is a zero-runtime-dependency SIEM log-streaming **core** for PHP
8.4+. You build one normalized security event; it produces exactly the bytes a
real SIEM ingests — Splunk HEC, Elastic ECS, ArcSight/syslog CEF, Graylog GELF,
or generic NDJSON. It does no network I/O, holds no credentials, and depends on
no framework.

## The two-tier story

Streaming logs to a SIEM is two jobs, and this package is only the first:

1. **Format** — turn a normalized event into each SIEM's wire schema. Pure,
   deterministic, dependency-free, and security-critical (record injection is
   prevented here). **This package.**
2. **Deliver** — ship the records: SSRF-guarded egress, TLS, batching, a queue,
   retries, a dead-letter queue, encrypted secrets. **The Laravel wrapper
   [`cboxdk/laravel-siem`]** (a separate package, built later), plus a
   `laravel-id` audit binding.

Splitting them keeps the security-sensitive formatting core small and testable in
isolation, and lets the delivery concerns live where a framework can do them
properly.

## Mental model

```
your app ──▶ SiemEvent ──▶ StreamFormatter ──▶ formatted record ──▶ StreamSink
           (normalize)      (per-SIEM schema)     (a string)         (deliver: wrapper)
```

- **`SiemEvent`** — one immutable, transport-neutral value object.
- **`StreamFormatter`** — `format(SiemEvent): string`, one record per event; five
  implementations ship. A batch is the formatter mapped over many events; framing
  is the transport's concern.
- **`StreamSink`** — a pure delivery interface. The core ships no implementation
  (only a `FakeStreamSink` for tests); the real sink is the wrapper's.

## Sections

- **[Quickstart](quickstart.md)** — build an event and format it, in one read.
- **[Requirements](requirements.md)** — PHP and extension versions.
- **[Core concepts](core-concepts/_index.md)** — the event model and each
  formatter's mapping to its SIEM's real schema.
- **[Extension points](extension-points/_index.md)** — write your own formatter
  against the contract.
- **[Security](security/_index.md)** — the record-injection threat model, the CEF
  escaping guarantee, and the honest scope boundary.

## Scope

This is a formatting core. Network delivery — SSRF-safe egress, TLS, auth, secret
storage, batching, retries — is deliberately **out of this package** and lives in
`cboxdk/laravel-siem`. See [Security](security/_index.md) for the boundary.

[`cboxdk/laravel-siem`]: https://github.com/cboxdk/laravel-siem
