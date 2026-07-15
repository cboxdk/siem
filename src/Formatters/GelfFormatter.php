<?php

declare(strict_types=1);

namespace Cbox\Siem\Formatters;

use Cbox\Siem\Contracts\StreamFormatter;
use Cbox\Siem\Enums\Severity;
use Cbox\Siem\ValueObjects\SiemEvent;

/**
 * Formats an event as a Graylog Extended Log Format (GELF) 1.1 message — the
 * shape Graylog ingests. GELF specifics:
 *
 * - `version` — always `"1.1"`.
 * - `host` — the source host (required by GELF). The core has no notion of a
 *   host, so it is a constructor argument; the Laravel wrapper sets the real one.
 * - `short_message` — required; the event message, or the action when no message.
 * - `timestamp` — epoch **seconds** with a millisecond decimal fraction (a
 *   float), as GELF expects — never milliseconds.
 * - `level` — a **numeric** syslog severity 0–7 (via
 *   {@see Severity::syslogLevel()}), not a keyword.
 * - additional fields — every extra datum is `_`-prefixed (`_action`, `_outcome`,
 *   the flattened context as `_<key>`, …). GELF **forbids** an additional field
 *   named `_id`, so a context key `id` is skipped rather than emitted.
 *
 * **Transport note:** GELF is famously available over UDP, but this package is
 * for audit/security data where silent datagram loss is unacceptable — the
 * Laravel wrapper delivers GELF over **TCP or HTTP only**, never UDP. Framing a
 * GELF/TCP stream (null-byte delimited) is the transport's concern.
 */
final class GelfFormatter implements StreamFormatter
{
    /**
     * Additional field names that carry the normalized event fields. A context
     * key colliding with one of these, or with the GELF-reserved `_id`, is
     * skipped so it cannot clobber a standard field or violate the spec.
     */
    private const array RESERVED_ADDITIONAL = [
        '_id',
        '_action', '_category', '_outcome', '_severity', '_event_id',
        '_actor_type', '_actor_id', '_target_type', '_target_id', '_source_ip',
    ];

    public function __construct(
        private readonly string $host = 'cbox-siem',
    ) {}

    public function format(SiemEvent $event): string
    {
        $message = [
            'version' => '1.1',
            'host' => $this->host,
            'short_message' => $event->message ?? $event->action,
            'timestamp' => (float) $event->occurredAt->format('U.v'),
            'level' => $event->severity->syslogLevel(),
            '_action' => $event->action,
            '_category' => $event->category->value,
            '_outcome' => $event->outcome->value,
            '_severity' => $event->severity->value,
            '_event_id' => $event->id,
        ];

        if ($event->actor !== null) {
            $message['_actor_type'] = $event->actor->type;
            $message['_actor_id'] = $event->actor->id;
        }

        if ($event->target !== null) {
            $message['_target_type'] = $event->target->type;
            $message['_target_id'] = $event->target->id;
        }

        if ($event->sourceIp !== null) {
            $message['_source_ip'] = $event->sourceIp;
        }

        foreach ($event->context as $key => $value) {
            $field = '_'.$key;

            // `_id` is reserved/forbidden by GELF; a context key must not clobber
            // a standard additional field either.
            if (in_array($field, self::RESERVED_ADDITIONAL, true)) {
                continue;
            }

            $message[$field] = $value;
        }

        return json_encode(
            $message,
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR,
        );
    }

    public function contentType(): string
    {
        return 'application/json';
    }

    public function name(): string
    {
        return 'gelf';
    }
}
