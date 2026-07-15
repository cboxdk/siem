<?php

declare(strict_types=1);

namespace Cbox\Siem\Contracts;

use Cbox\Siem\ValueObjects\SiemEvent;

/**
 * Turns one normalized {@see SiemEvent} into one formatted record — the string a
 * particular SIEM ingests (a CEF line, an ECS JSON document, a Splunk HEC
 * envelope, an NDJSON row). A formatter handles exactly one event; a **batch**
 * is produced by mapping a formatter over many events, and any framing between
 * records (newline-delimited NDJSON, HEC concatenation, syslog envelopes) is the
 * transport's concern — the {@see StreamSink} — not the formatter's.
 *
 * Implementations MUST be pure and deterministic: the same event yields the same
 * bytes, with no I/O and no ambient state.
 */
interface StreamFormatter
{
    /**
     * Format a single event into one record. The returned string never contains
     * a record-separating raw newline that a downstream syslog/NDJSON framer
     * could mistake for a record boundary; any newline inside a value is escaped.
     */
    public function format(SiemEvent $event): string;

    /**
     * The MIME content type of a record produced by this formatter (e.g.
     * `application/json` or `text/plain`), for the transport to set on the wire.
     */
    public function contentType(): string;

    /**
     * A short, stable identifier for this formatter (e.g. `cef`, `ecs`,
     * `splunk-hec`, `json`), for logging and configuration.
     */
    public function name(): string;
}
