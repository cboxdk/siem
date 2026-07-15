<?php

declare(strict_types=1);

use Cbox\Siem\Formatters\JsonFormatter;
use Cbox\Siem\Tests\Fixtures\SiemEventFixture;
use Cbox\Siem\ValueObjects\SiemEvent;

it('produces deterministic single-line JSON that parses back', function (): void {
    $formatter = new JsonFormatter;
    $event = SiemEventFixture::full();

    $json = $formatter->format($event);

    expect($json)->not->toContain("\n");
    expect($formatter->format($event))->toBe($json);   // deterministic

    /** @var array<string, mixed> $decoded */
    $decoded = json_decode($json, true, 512, JSON_THROW_ON_ERROR);

    expect($decoded['id'])->toBe('evt_01HZX')
        ->and($decoded['timestamp'])->toBe('2026-07-15T12:34:56.789Z')
        ->and($decoded['action'])->toBe('user-login')
        ->and($decoded['category'])->toBe('authentication')
        ->and($decoded['outcome'])->toBe('success')
        ->and($decoded['severity'])->toBe('medium')
        ->and($decoded['actor'])->toBe(['type' => 'user', 'id' => '42'])
        ->and($decoded['target'])->toBe(['type' => 'session', 'id' => 'sess_9'])
        ->and($decoded['source_ip'])->toBe('203.0.113.7')
        ->and($decoded['message'])->toBe('User 42 signed in')
        ->and($decoded['context'])->toBe(['method' => 'password', 'attempts' => 1, 'mfa' => true]);
});

it('is UTF-8 safe and does not escape slashes or unicode', function (): void {
    $event = SiemEventFixture::minimal();
    $withUnicode = new SiemEvent(
        id: $event->id,
        occurredAt: $event->occurredAt,
        action: 'path/changed',
        category: $event->category,
        outcome: $event->outcome,
        message: 'blåbærgrød /etc/passwd',
    );

    $json = (new JsonFormatter)->format($withUnicode);

    expect($json)->toContain('path/changed')          // slash not escaped
        ->and($json)->toContain('blåbærgrød')          // unicode preserved
        ->and($json)->toContain('/etc/passwd');
});

it('omits optional fields on a minimal event', function (): void {
    $json = (new JsonFormatter)->format(SiemEventFixture::minimal());
    /** @var array<string, mixed> $decoded */
    $decoded = json_decode($json, true, 512, JSON_THROW_ON_ERROR);

    expect($decoded)->not->toHaveKeys(['actor', 'target', 'source_ip', 'message', 'context']);
});

it('reports its name and content type', function (): void {
    $formatter = new JsonFormatter;

    expect($formatter->name())->toBe('json')
        ->and($formatter->contentType())->toBe('application/json');
});
