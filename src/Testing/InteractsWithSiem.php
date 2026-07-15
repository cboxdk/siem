<?php

declare(strict_types=1);

namespace Cbox\Siem\Testing;

use Cbox\Siem\Enums\EventCategory;
use Cbox\Siem\Enums\Outcome;
use Cbox\Siem\Enums\Severity;
use Cbox\Siem\ValueObjects\Party;
use Cbox\Siem\ValueObjects\SiemEvent;
use DateTimeImmutable;

/**
 * The dogfooded testing seam for consumers (and this package's own suite):
 * compose it into a `TestCase` to get a shared {@see FakeStreamSink} and a
 * one-liner {@see SiemEvent} factory with sensible, deterministic defaults, so a
 * test can build an event and assert what a formatter/sink did without repeating
 * construction boilerplate.
 */
trait InteractsWithSiem
{
    protected ?FakeStreamSink $fakeStreamSink = null;

    /**
     * A shared {@see FakeStreamSink} for the current test.
     */
    protected function fakeSiemSink(): FakeStreamSink
    {
        return $this->fakeStreamSink ??= new FakeStreamSink;
    }

    /**
     * Build a {@see SiemEvent} with deterministic defaults; pass only what the
     * test cares about. The default `occurredAt` is a fixed instant so formatter
     * output is byte-stable across runs.
     *
     * @param  array<string, scalar|null>  $context
     */
    protected function siemEvent(
        string $id = 'evt_01HZ',
        ?DateTimeImmutable $occurredAt = null,
        string $action = 'user-login',
        EventCategory $category = EventCategory::Authentication,
        Outcome $outcome = Outcome::Success,
        Severity $severity = Severity::Info,
        ?Party $actor = null,
        ?Party $target = null,
        ?string $sourceIp = null,
        ?string $message = null,
        array $context = [],
    ): SiemEvent {
        return new SiemEvent(
            id: $id,
            occurredAt: $occurredAt ?? new DateTimeImmutable('2026-07-15T12:34:56.789+00:00'),
            action: $action,
            category: $category,
            outcome: $outcome,
            severity: $severity,
            actor: $actor,
            target: $target,
            sourceIp: $sourceIp,
            message: $message,
            context: $context,
        );
    }
}
