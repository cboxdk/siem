<?php

declare(strict_types=1);

namespace Cbox\Siem\Formatters;

use Cbox\Siem\Contracts\StreamFormatter;
use Cbox\Siem\Enums\EventCategory;
use Cbox\Siem\Enums\Outcome;
use Cbox\Siem\ValueObjects\SiemEvent;
use DateTimeZone;

/**
 * Formats an event as an Elastic Common Schema (ECS) JSON document — the shape
 * Elasticsearch, Kibana, and the Elastic SIEM expect. Field names are the real
 * ECS field sets, not approximations:
 *
 * - `@timestamp` — RFC-3339, always normalized to UTC with millisecond
 *   precision and a `Z` suffix (never an epoch number).
 * - `ecs.version` — the ECS schema version these documents conform to, pinned so
 *   an ingest pipeline can map them deterministically.
 * - `event.id`, `event.action`, `event.outcome` — core ECS `event.*` fields;
 *   `event.outcome` is always one of ECS's `success` / `failure` / `unknown`.
 * - `event.category` — an array (ECS types it as an array), each value drawn from
 *   the ECS-allowed keyword set via {@see EventCategory::ecsCategory()}.
 * - `event.type` — an array of ECS `event.type` keywords derived from the
 *   category and outcome (`allowed` / `denied` for access decisions, `change`
 *   for configuration/audit, `indicator` for threat, else `info`).
 * - `event.kind` — `"event"`, the ECS kind for a normal logged event.
 * - `log.level` — the syslog-style level from the event severity.
 * - `user.id` — the actor's id (an actor is the ECS `user`).
 * - `source.ip` — the originating address.
 * - `message` — the human-readable description.
 * - `labels.*` — the already-flattened context bag (ECS's designated place for
 *   arbitrary user key/value detail).
 * - `cbox.*` — a custom namespace holding what ECS has no exact field for: the
 *   raw domain category (so nothing is lost when it maps to a broader ECS
 *   keyword) and the actor/target `type`, plus the target id.
 *
 * The output is a single line (no pretty-printing), UTF-8 safe, and
 * deterministic.
 */
final class EcsFormatter implements StreamFormatter
{
    /**
     * The ECS schema version the emitted documents conform to.
     */
    public const string ECS_VERSION = '8.11.0';

    public function format(SiemEvent $event): string
    {
        return json_encode(
            $this->document($event),
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR,
        );
    }

    /**
     * The ECS document as an associative array, exposed so callers can embed it
     * (e.g. inside another envelope) or assert against its structure directly.
     *
     * @return array<string, mixed>
     */
    public function document(SiemEvent $event): array
    {
        /** @var array<string, mixed> $cbox */
        $cbox = ['category' => $event->category->value];

        $document = [
            '@timestamp' => $event->occurredAt
                ->setTimezone(new DateTimeZone('UTC'))
                ->format('Y-m-d\TH:i:s.v\Z'),
            'ecs' => ['version' => self::ECS_VERSION],
            'event' => [
                'id' => $event->id,
                'action' => $event->action,
                'category' => [$event->category->ecsCategory()],
                'type' => $this->ecsTypes($event),
                'kind' => 'event',
                'outcome' => $event->outcome->value,
            ],
            'log' => ['level' => $event->severity->logLevel()],
        ];

        if ($event->message !== null) {
            $document['message'] = $event->message;
        }

        if ($event->actor !== null) {
            $document['user'] = ['id' => $event->actor->id];
            $cbox['actor'] = ['type' => $event->actor->type];
        }

        if ($event->target !== null) {
            $cbox['target'] = ['type' => $event->target->type, 'id' => $event->target->id];
        }

        if ($event->sourceIp !== null) {
            $document['source'] = ['ip' => $event->sourceIp];
        }

        if ($event->context !== []) {
            $document['labels'] = $event->context;
        }

        $document['cbox'] = $cbox;

        return $document;
    }

    /**
     * The ECS `event.type` keywords for this event. Access decisions map to
     * `allowed` / `denied` by outcome, configuration and audit to `change`,
     * threat to `indicator`, and everything else to the neutral `info`. Every
     * returned value is a member of the ECS `event.type` allowed set.
     *
     * @return list<string>
     */
    private function ecsTypes(SiemEvent $event): array
    {
        return match ($event->category) {
            EventCategory::Authentication,
            EventCategory::Authorization,
            EventCategory::Iam => match ($event->outcome) {
                Outcome::Success => ['allowed'],
                Outcome::Failure => ['denied'],
                Outcome::Unknown => ['info'],
            },
            EventCategory::Configuration, EventCategory::Audit => ['change'],
            EventCategory::Threat => ['indicator'],
            EventCategory::Session => ['info'],
        };
    }

    public function contentType(): string
    {
        return 'application/json';
    }

    public function name(): string
    {
        return 'ecs';
    }
}
