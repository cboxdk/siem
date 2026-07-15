# Changelog

All notable changes to `cboxdk/siem` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

_Nothing yet._

## [0.1.0] - 2026-07-15

Initial public release — the zero-dependency formatting core of a two-tier SIEM
log-streaming capability. Delivery (SSRF-guarded HTTP, queue, retry/DLQ,
encrypted secrets) is intentionally **out of this package** and ships in the
Laravel wrapper `cboxdk/laravel-siem`.

### Added

- **Normalized security event** (`ValueObjects\SiemEvent`) — an immutable
  `final readonly` value object with a stable id, `DateTimeImmutable $occurredAt`,
  action, `EventCategory`, `Outcome`, `Severity`, optional actor/target
  (`ValueObjects\Party`), optional source IP and message, and an
  already-flattened `array<string, scalar|null> $context` bag. Flattening nested
  structures is the caller's job, documented explicitly.
- **Enums** — `Enums\EventCategory` (authentication, authorization, iam,
  configuration, session, threat, audit) with a best-fit `ecsCategory()` mapping
  onto the valid ECS `event.category` keyword set; `Enums\Outcome`
  (success/failure/unknown, the ECS vocabulary verbatim); `Enums\Severity`
  (info/low/medium/high/critical) with `cef()` (0–10), `logLevel()` (ECS
  `log.level`), and `syslogLevel()` (numeric 0–7 for GELF) mappings.
- **`Formatters\JsonFormatter`** — deterministic single-line, UTF-8-safe JSON;
  NDJSON-friendly.
- **`Formatters\EcsFormatter`** — Elastic Common Schema: `@timestamp` (RFC-3339
  UTC), pinned `ecs.version`, `event.{id,action,category[],type[],kind,outcome}`,
  `log.level`, `user.id`, `source.ip`, `labels.*` for context, and a custom
  `cbox.*` namespace for the lossless raw category and actor/target types.
- **`Formatters\CefFormatter`** — ArcSight/syslog CEF:
  `CEF:0|Cbox|<product>|<version>|<signatureId>|<name>|<severity 0–10>|<extension>`,
  configurable in vendor/product/version. The security-critical formatter.
- **`Formatters\SplunkHecFormatter`** — Splunk HTTP Event Collector envelope
  `{"time": <epoch-seconds.float>, "sourcetype": ..., "event": {...}}`; `time` is
  epoch **seconds** (with a millisecond decimal), configurable sourcetype/source.
- **`Formatters\GelfFormatter`** — Graylog GELF 1.1: `version` `1.1`, required
  `host`, `short_message`, epoch-seconds `timestamp`, **numeric** syslog `level`
  (0–7), and `_`-prefixed additional fields. The GELF-reserved `_id` additional
  field is forbidden — a colliding context key is skipped. Transport is TCP/HTTP
  only (a wrapper concern); UDP is unsuitable for audit data.
- **`Support\CefEscaper`** — the isolated, tested CEF escaping. Backslash is
  escaped first; header escapes `\` and `|`; extension values escape `\` and `=`
  (the modern Micro Focus rule); CR/LF are neutralized **unconditionally** in both
  contexts so no raw newline is ever emitted.
- **Contracts** — `Contracts\StreamFormatter` (`format`/`contentType`/`name`) and
  `Contracts\StreamSink` (pure delivery interface, no implementation in the core),
  with a transport-neutral `ValueObjects\StreamTarget` (opaque `endpoint`).
- **Testing seam** — `Testing\FakeStreamSink` (captures batches + targets, with
  assertions) and the dogfooded `Testing\InteractsWithSiem` trait (shared fake +
  a deterministic `SiemEvent` factory); the package's own suite uses them.
- **Supply-chain tooling** — `composer license-check` (permissive-license gate,
  correct SPDX `AND`/`OR` handling) and `composer sbom` (deterministic CycloneDX
  1.5 SBOM), wired into CI alongside `composer audit`.

### Security

- Log/record injection during formatting is closed at the source. The CEF
  adversarial test proves that an event carrying `|`, `=`, `\`, and CR/LF in its
  action, message, and context cannot forge a header field, an extension key, or
  a second syslog record. JSON-based formatters escape control characters via
  `json_encode` by construction.

### Scope

- Network delivery — SSRF-guarded egress, TLS, batching, queue, retry/DLQ, and
  encrypted secrets — is intentionally **out of this package** and lives in the
  Laravel wrapper `cboxdk/laravel-siem`, together with a `laravel-id` audit
  binding. This core does no I/O and has zero runtime dependencies.

[Unreleased]: https://github.com/cboxdk/siem/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/cboxdk/siem/releases/tag/v0.1.0
