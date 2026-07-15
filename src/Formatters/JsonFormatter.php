<?php

declare(strict_types=1);

namespace Cbox\Siem\Formatters;

use Cbox\Siem\Contracts\StreamFormatter;
use Cbox\Siem\ValueObjects\SiemEvent;

/**
 * A generic, deterministic single-line JSON formatter — the neutral choice when
 * you are not targeting a specific SIEM's schema. The output is one line with no
 * embedded raw newline, so a stream of records is directly NDJSON: join the
 * formatted records with `"\n"` and you have a valid newline-delimited JSON body.
 *
 * Encoding is UTF-8 safe (`JSON_UNESCAPED_UNICODE`) and does not escape slashes,
 * and the key order is fixed by construction, so the same event always produces
 * the exact same bytes.
 */
final class JsonFormatter implements StreamFormatter
{
    public function format(SiemEvent $event): string
    {
        $document = [
            'id' => $event->id,
            'timestamp' => $event->occurredAt
                ->setTimezone(new \DateTimeZone('UTC'))
                ->format('Y-m-d\TH:i:s.v\Z'),
            'action' => $event->action,
            'category' => $event->category->value,
            'outcome' => $event->outcome->value,
            'severity' => $event->severity->value,
        ];

        if ($event->actor !== null) {
            $document['actor'] = ['type' => $event->actor->type, 'id' => $event->actor->id];
        }

        if ($event->target !== null) {
            $document['target'] = ['type' => $event->target->type, 'id' => $event->target->id];
        }

        if ($event->sourceIp !== null) {
            $document['source_ip'] = $event->sourceIp;
        }

        if ($event->message !== null) {
            $document['message'] = $event->message;
        }

        if ($event->context !== []) {
            $document['context'] = $event->context;
        }

        return json_encode(
            $document,
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR,
        );
    }

    public function contentType(): string
    {
        return 'application/json';
    }

    public function name(): string
    {
        return 'json';
    }
}
