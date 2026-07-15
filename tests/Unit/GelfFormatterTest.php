<?php

declare(strict_types=1);

use Cbox\Siem\Enums\EventCategory;
use Cbox\Siem\Enums\Outcome;
use Cbox\Siem\Enums\Severity;
use Cbox\Siem\Formatters\GelfFormatter;
use Cbox\Siem\Tests\Fixtures\SiemEventFixture;
use Cbox\Siem\ValueObjects\SiemEvent;

/**
 * @return array<string, mixed>
 */
function decodeGelf(string $json): array
{
    /** @var array<string, mixed> $decoded */
    $decoded = json_decode($json, true, 512, JSON_THROW_ON_ERROR);

    return $decoded;
}

it('emits a GELF 1.1 message', function (): void {
    $gelf = decodeGelf((new GelfFormatter('edge-1'))->format(SiemEventFixture::full()));

    expect($gelf['version'])->toBe('1.1')
        ->and($gelf['host'])->toBe('edge-1')
        ->and($gelf['short_message'])->toBe('User 42 signed in')
        ->and($gelf['_action'])->toBe('user-login')
        ->and($gelf['_outcome'])->toBe('success')
        ->and($gelf['_event_id'])->toBe('evt_01HZX')
        ->and($gelf['_actor_type'])->toBe('user')
        ->and($gelf['_source_ip'])->toBe('203.0.113.7')
        ->and($gelf['_method'])->toBe('password');   // flattened context, _-prefixed
});

it('uses short_message = action when there is no message', function (): void {
    $gelf = decodeGelf((new GelfFormatter)->format(SiemEventFixture::minimal()));

    expect($gelf['short_message'])->toBe('config-changed')
        ->and($gelf['host'])->toBe('cbox-siem');
});

it('uses a NUMERIC syslog level 0-7', function (): void {
    $critical = decodeGelf((new GelfFormatter)->format(SiemEventFixture::cefInjection())); // Critical
    $info = decodeGelf((new GelfFormatter)->format(SiemEventFixture::full()));             // Medium

    expect($critical['level'])->toBe(2)      // critical -> 2
        ->and($info['level'])->toBe(4);      // medium -> warning -> 4
});

it('uses timestamp as epoch SECONDS with a decimal, not milliseconds', function (): void {
    $gelf = decodeGelf((new GelfFormatter)->format(SiemEventFixture::full()));

    expect($gelf['timestamp'])->toBeFloat()
        ->and(strlen((string) (int) $gelf['timestamp']))->toBe(10);
});

it('forbids the reserved _id additional field and drops a colliding context key', function (): void {
    $event = new SiemEvent(
        id: 'evt_1',
        occurredAt: new DateTimeImmutable('2026-07-15T00:00:00Z'),
        action: 'noop',
        category: EventCategory::Audit,
        outcome: Outcome::Unknown,
        severity: Severity::Info,
        context: ['id' => 'should-be-dropped', 'ok' => 'kept'],
    );

    $gelf = decodeGelf((new GelfFormatter)->format($event));

    expect($gelf)->not->toHaveKey('_id')
        ->and($gelf['_ok'])->toBe('kept');
});

it('reports its name and content type', function (): void {
    $formatter = new GelfFormatter;

    expect($formatter->name())->toBe('gelf')
        ->and($formatter->contentType())->toBe('application/json');
});
