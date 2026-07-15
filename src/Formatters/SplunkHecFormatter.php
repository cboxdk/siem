<?php

declare(strict_types=1);

namespace Cbox\Siem\Formatters;

use Cbox\Siem\Contracts\StreamFormatter;
use Cbox\Siem\ValueObjects\SiemEvent;

/**
 * Formats an event as a Splunk HTTP Event Collector (HEC) envelope — the JSON
 * object the HEC `/services/collector` endpoint ingests:
 *
 *     {"time": <epoch-seconds.float>, "sourcetype": "cbox:siem", "event": { ... }}
 *
 * HEC-specific mapping:
 * - `time` — event time as epoch **seconds** with millisecond fraction (a float),
 *   which is exactly what HEC expects for its `time` field.
 * - `sourcetype` — a configurable Splunk sourcetype (default `cbox:siem`).
 * - `source` — an optional configurable Splunk source (omitted when not set).
 * - `event` — the structured security event as a nested object (id, action,
 *   category, outcome, severity, actor, target, source_ip, message, context).
 *
 * Records are single-line and deterministic, so concatenating them (HEC accepts
 * back-to-back JSON objects in one request body) yields a valid batch.
 */
final class SplunkHecFormatter implements StreamFormatter
{
    public function __construct(
        private readonly string $sourcetype = 'cbox:siem',
        private readonly ?string $source = null,
    ) {}

    public function format(SiemEvent $event): string
    {
        $envelope = [
            'time' => (float) $event->occurredAt->format('U.v'),
            'sourcetype' => $this->sourcetype,
        ];

        if ($this->source !== null) {
            $envelope['source'] = $this->source;
        }

        $envelope['event'] = $this->eventPayload($event);

        return json_encode(
            $envelope,
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR,
        );
    }

    /**
     * The structured `event` payload carried inside the HEC envelope.
     *
     * @return array<string, mixed>
     */
    private function eventPayload(SiemEvent $event): array
    {
        $payload = [
            'id' => $event->id,
            'action' => $event->action,
            'category' => $event->category->value,
            'outcome' => $event->outcome->value,
            'severity' => $event->severity->value,
        ];

        if ($event->actor !== null) {
            $payload['actor'] = ['type' => $event->actor->type, 'id' => $event->actor->id];
        }

        if ($event->target !== null) {
            $payload['target'] = ['type' => $event->target->type, 'id' => $event->target->id];
        }

        if ($event->sourceIp !== null) {
            $payload['source_ip'] = $event->sourceIp;
        }

        if ($event->message !== null) {
            $payload['message'] = $event->message;
        }

        if ($event->context !== []) {
            $payload['context'] = $event->context;
        }

        return $payload;
    }

    public function contentType(): string
    {
        return 'application/json';
    }

    public function name(): string
    {
        return 'splunk-hec';
    }
}
