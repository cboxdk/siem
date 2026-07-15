<?php

declare(strict_types=1);

use Cbox\Siem\Enums\EventCategory;
use Cbox\Siem\Enums\Outcome;
use Cbox\Siem\Formatters\EcsFormatter;
use Cbox\Siem\Tests\Fixtures\SiemEventFixture;
use Cbox\Siem\ValueObjects\SiemEvent;

/**
 * @return array<string, mixed>
 */
function decodeEcs(string $json): array
{
    /** @var array<string, mixed> $decoded */
    $decoded = json_decode($json, true, 512, JSON_THROW_ON_ERROR);

    return $decoded;
}

it('emits real ECS field names for a full event', function (): void {
    $doc = decodeEcs((new EcsFormatter)->format(SiemEventFixture::full()));

    expect($doc['@timestamp'])->toBe('2026-07-15T12:34:56.789Z')
        ->and($doc['ecs'])->toBe(['version' => EcsFormatter::ECS_VERSION])
        ->and($doc['event']['action'])->toBe('user-login')
        ->and($doc['event']['id'])->toBe('evt_01HZX')
        ->and($doc['event']['category'])->toBe(['authentication'])
        ->and($doc['event']['kind'])->toBe('event')
        ->and($doc['event']['outcome'])->toBe('success')
        ->and($doc['log']['level'])->toBe('warning')          // Severity::Medium
        ->and($doc['user']['id'])->toBe('42')
        ->and($doc['source']['ip'])->toBe('203.0.113.7')
        ->and($doc['message'])->toBe('User 42 signed in')
        ->and($doc['labels'])->toBe(['method' => 'password', 'attempts' => 1, 'mfa' => true])
        ->and($doc['cbox']['actor'])->toBe(['type' => 'user'])
        ->and($doc['cbox']['target'])->toBe(['type' => 'session', 'id' => 'sess_9']);
});

it('always emits a valid event.kind and event.outcome', function (): void {
    foreach (Outcome::cases() as $outcome) {
        $event = SiemEventFixture::minimal();
        $doc = decodeEcs((new EcsFormatter)->format(new SiemEvent(
            id: $event->id,
            occurredAt: $event->occurredAt,
            action: $event->action,
            category: $event->category,
            outcome: $outcome,
        )));

        expect($doc['event']['kind'])->toBe('event')
            ->and($doc['event']['outcome'])->toBeIn(['success', 'failure', 'unknown']);
    }
});

it('emits event.category and event.type as arrays', function (): void {
    $doc = decodeEcs((new EcsFormatter)->format(SiemEventFixture::full()));

    expect($doc['event']['category'])->toBeArray()->toBe(['authentication'])
        ->and($doc['event']['type'])->toBeArray()->toBe(['allowed']);   // auth + success
});

it('maps a failed access decision to event.type denied', function (): void {
    $event = new SiemEvent(
        id: 'x',
        occurredAt: new DateTimeImmutable('2026-07-15T00:00:00Z'),
        action: 'login',
        category: EventCategory::Authentication,
        outcome: Outcome::Failure,
    );

    $doc = decodeEcs((new EcsFormatter)->format($event));

    expect($doc['event']['type'])->toBe(['denied']);
});

it('preserves the exact domain category in cbox.category even when ECS broadens it', function (): void {
    // Audit has no ECS category and maps to "configuration"; the raw value stays.
    $doc = decodeEcs((new EcsFormatter)->format(SiemEventFixture::minimal()));

    expect($doc['event']['category'])->toBe(['configuration'])
        ->and($doc['cbox']['category'])->toBe('configuration');
});

it('omits optional fields on a minimal event', function (): void {
    $doc = decodeEcs((new EcsFormatter)->format(SiemEventFixture::minimal()));

    expect($doc)->not->toHaveKeys(['user', 'source', 'message', 'labels']);
});

it('reports its name and content type', function (): void {
    $formatter = new EcsFormatter;

    expect($formatter->name())->toBe('ecs')
        ->and($formatter->contentType())->toBe('application/json');
});
