<?php

declare(strict_types=1);

namespace Cbox\Siem\ValueObjects;

use Cbox\Siem\Enums\EventCategory;
use Cbox\Siem\Enums\Outcome;
use Cbox\Siem\Enums\Severity;
use DateTimeImmutable;

/**
 * A normalized security event — the single, transport-neutral value object every
 * formatter consumes. It is the one shape your application produces; the
 * formatters translate it into what each SIEM ingests (Splunk HEC, ECS, CEF,
 * NDJSON). Producing this object correctly is the whole job on the application
 * side; picking a formatter is the whole job on the delivery side.
 *
 * The event is immutable by construction. `$context` is an **already-flattened**
 * bag of extra key/value detail: keys are strings and values are scalars or
 * null. Flattening nested structures (objects, arrays) into dotted keys — or
 * dropping them — is the caller's responsibility, because each SIEM disagrees on
 * how nesting should be represented and the core refuses to guess.
 */
final readonly class SiemEvent
{
    /**
     * @param  string  $id  A stable, unique identifier for this event (used as
     *                      ECS `event.id`, CEF `externalId`, and the JSON `id`).
     * @param  DateTimeImmutable  $occurredAt  When the event happened. Emitted as
     *                                         ISO-8601 UTC / epoch, so its timezone is respected but
     *                                         the wire form is always normalized to UTC.
     * @param  string  $action  What happened, as a short stable slug
     *                          (`user-login`, `role-granted`, `config-changed`).
     * @param  EventCategory  $category  The normalized category of the event.
     * @param  Outcome  $outcome  Whether it succeeded, failed, or is unknown.
     * @param  Severity  $severity  How serious it is (drives CEF severity and
     *                              ECS `log.level`). Defaults to {@see Severity::Info}.
     * @param  Party|null  $actor  Who performed the action, if known.
     * @param  Party|null  $target  What the action was performed on, if known.
     * @param  string|null  $sourceIp  The originating IP address, if known.
     * @param  string|null  $message  A human-readable description, if any.
     * @param  array<string, scalar|null>  $context  Already-flattened extra detail.
     */
    public function __construct(
        public string $id,
        public DateTimeImmutable $occurredAt,
        public string $action,
        public EventCategory $category,
        public Outcome $outcome,
        public Severity $severity = Severity::Info,
        public ?Party $actor = null,
        public ?Party $target = null,
        public ?string $sourceIp = null,
        public ?string $message = null,
        public array $context = [],
    ) {}
}
