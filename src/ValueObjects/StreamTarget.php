<?php

declare(strict_types=1);

namespace Cbox\Siem\ValueObjects;

use Cbox\Siem\Contracts\StreamSink;

/**
 * Where a stream of formatted records should be delivered — as pure data. This
 * core is transport-agnostic on purpose: `endpoint` is an **opaque** string the
 * core never parses, dials, or validates. It might be an HTTPS URL, a
 * `host:port` for syslog, a file path, or a queue name — that interpretation
 * belongs entirely to the {@see StreamSink} implementation
 * that consumes it (the SSRF-guarded HTTP sink lives in the Laravel wrapper, not
 * here). Nothing in this object assumes a URL or a network.
 *
 * `options` is a flat bag of transport hints (a Splunk index, a syslog facility,
 * a sourcetype override, …); like the event context, values are scalars or null.
 */
final readonly class StreamTarget
{
    /**
     * @param  string  $name  A logical name for the destination (for logging and
     *                        routing), e.g. `splunk-prod` or `elastic-audit`.
     * @param  string  $endpoint  An opaque destination string the core never
     *                            interprets; the sink decides what it means.
     * @param  array<string, scalar|null>  $options  Transport hints for the sink.
     */
    public function __construct(
        public string $name,
        public string $endpoint,
        public array $options = [],
    ) {}
}
