<?php

declare(strict_types=1);

namespace Cbox\Siem\Formatters;

use Cbox\Siem\Contracts\StreamFormatter;
use Cbox\Siem\Enums\Severity;
use Cbox\Siem\Support\CefEscaper;
use Cbox\Siem\ValueObjects\SiemEvent;

/**
 * Formats an event as an ArcSight Common Event Format (CEF) record — the shape
 * ArcSight and most syslog-based SIEMs ingest:
 *
 *     CEF:0|Cbox|<product>|<version>|<signatureId>|<name>|<severity>|<extension>
 *
 * This is the security-critical formatter: CEF is a single syslog line, so every
 * field is escaped through {@see CefEscaper} to guarantee that no value can
 * break out of its field — a `|` cannot forge a header boundary, a `=` cannot
 * forge an extension key, and a newline cannot inject a second (attacker-forged)
 * record. See {@see CefEscaper} for the exact rules.
 *
 * Mapping to the CEF field/extension dictionary:
 * - header signature id ← event action; header name ← message (or action);
 *   header severity ← {@see Severity::cef()} (0–10).
 * - `rt` ← event time in milliseconds since the epoch.
 * - `cat` ← the raw domain category; `act` ← action; `outcome` ← outcome.
 * - `externalId` ← event id; `src` ← source IP; `suser` ← actor id.
 * - `actorType` / `targetType` / `targetId` ← the actor and target `type`/`id`.
 * - `msg` ← message; each flattened context entry ← `cbox_<key>`.
 */
final class CefFormatter implements StreamFormatter
{
    public function __construct(
        private readonly string $vendor = 'Cbox',
        private readonly string $product = 'SIEM',
        private readonly string $productVersion = '0.1.0',
    ) {}

    public function format(SiemEvent $event): string
    {
        $header = implode('|', [
            'CEF:0',
            CefEscaper::header($this->vendor),
            CefEscaper::header($this->product),
            CefEscaper::header($this->productVersion),
            CefEscaper::header($event->action),
            CefEscaper::header($event->message ?? $event->action),
            (string) $event->severity->cef(),
        ]);

        return $header.'|'.$this->extension($event);
    }

    /**
     * Build the escaped ` `-separated `key=value` extension string.
     */
    private function extension(SiemEvent $event): string
    {
        /** @var array<string, string> $fields */
        $fields = [
            'rt' => $event->occurredAt->format('Uv'),
            'cat' => $event->category->value,
            'act' => $event->action,
            'outcome' => $event->outcome->value,
            'externalId' => $event->id,
        ];

        if ($event->sourceIp !== null) {
            $fields['src'] = $event->sourceIp;
        }

        if ($event->actor !== null) {
            $fields['suser'] = $event->actor->id;
            $fields['actorType'] = $event->actor->type;
        }

        if ($event->target !== null) {
            $fields['targetType'] = $event->target->type;
            $fields['targetId'] = $event->target->id;
        }

        if ($event->message !== null) {
            $fields['msg'] = $event->message;
        }

        foreach ($event->context as $key => $value) {
            if ($value === null) {
                continue;
            }

            $fields['cbox_'.$key] = $this->scalarToString($value);
        }

        $pairs = [];
        foreach ($fields as $key => $value) {
            $pairs[] = $key.'='.CefEscaper::extensionValue($value);
        }

        return implode(' ', $pairs);
    }

    private function scalarToString(string|int|float|bool $value): string
    {
        return match (true) {
            is_bool($value) => $value ? 'true' : 'false',
            default => (string) $value,
        };
    }

    public function contentType(): string
    {
        return 'text/plain';
    }

    public function name(): string
    {
        return 'cef';
    }
}
