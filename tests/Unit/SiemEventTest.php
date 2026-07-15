<?php

declare(strict_types=1);

use Cbox\Siem\Enums\EventCategory;
use Cbox\Siem\Enums\Outcome;
use Cbox\Siem\Enums\Severity;
use Cbox\Siem\ValueObjects\Party;
use Cbox\Siem\ValueObjects\SiemEvent;

it('defaults severity to Info and optional parties to null', function (): void {
    $event = new SiemEvent(
        id: 'e1',
        occurredAt: new DateTimeImmutable('2026-07-15T00:00:00Z'),
        action: 'ping',
        category: EventCategory::Session,
        outcome: Outcome::Success,
    );

    expect($event->severity)->toBe(Severity::Info)
        ->and($event->actor)->toBeNull()
        ->and($event->target)->toBeNull()
        ->and($event->sourceIp)->toBeNull()
        ->and($event->message)->toBeNull()
        ->and($event->context)->toBe([]);
});

it('is immutable (readonly properties cannot be reassigned)', function (): void {
    $event = new SiemEvent(
        id: 'e1',
        occurredAt: new DateTimeImmutable('2026-07-15T00:00:00Z'),
        action: 'ping',
        category: EventCategory::Session,
        outcome: Outcome::Success,
    );

    expect(fn () => $event->action = 'other')->toThrow(Error::class);
});

it('builds a party with the readable named constructor', function (): void {
    $party = Party::of('service', 'billing');

    expect($party->type)->toBe('service')->and($party->id)->toBe('billing');
});
