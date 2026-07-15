<?php

declare(strict_types=1);

use Cbox\Siem\Formatters\SplunkHecFormatter;
use Cbox\Siem\Tests\Fixtures\SiemEventFixture;

/**
 * @return array<string, mixed>
 */
function decodeHec(string $json): array
{
    /** @var array<string, mixed> $decoded */
    $decoded = json_decode($json, true, 512, JSON_THROW_ON_ERROR);

    return $decoded;
}

it('wraps the event in a HEC envelope', function (): void {
    $envelope = decodeHec((new SplunkHecFormatter)->format(SiemEventFixture::full()));

    expect($envelope)->toHaveKeys(['time', 'sourcetype', 'event'])
        ->and($envelope['sourcetype'])->toBe('cbox:siem')
        ->and($envelope['event']['id'])->toBe('evt_01HZX')
        ->and($envelope['event']['action'])->toBe('user-login')
        ->and($envelope['event']['outcome'])->toBe('success')
        ->and($envelope['event']['actor'])->toBe(['type' => 'user', 'id' => '42'])
        ->and($envelope['event']['source_ip'])->toBe('203.0.113.7')
        ->and($envelope['event']['context'])->toBe(['method' => 'password', 'attempts' => 1, 'mfa' => true]);
});

it('uses HEC time as epoch SECONDS (~10 digits), not milliseconds', function (): void {
    $envelope = decodeHec((new SplunkHecFormatter)->format(SiemEventFixture::full()));

    $time = $envelope['time'];

    expect($time)->toBeFloat();
    // 2026 epoch seconds are ~1.75e9 -> 10 integer digits; milliseconds would be 13.
    expect(strlen((string) (int) $time))->toBe(10)
        ->and($time)->toBeGreaterThan(1_000_000_000)
        ->and($time)->toBeLessThan(10_000_000_000);
});

it('honours a configured sourcetype and source', function (): void {
    $envelope = decodeHec((new SplunkHecFormatter('acme:audit', 'edge-1'))->format(SiemEventFixture::minimal()));

    expect($envelope['sourcetype'])->toBe('acme:audit')
        ->and($envelope['source'])->toBe('edge-1');
});

it('omits source when not configured', function (): void {
    $envelope = decodeHec((new SplunkHecFormatter)->format(SiemEventFixture::minimal()));

    expect($envelope)->not->toHaveKey('source');
});

it('produces single-line records that concatenate into an NDJSON batch', function (): void {
    $formatter = new SplunkHecFormatter;
    $records = array_map(
        static fn (): string => $formatter->format(SiemEventFixture::minimal()),
        [1, 2],
    );

    $batch = implode("\n", $records);

    expect($records[0])->not->toContain("\n");
    foreach (explode("\n", $batch) as $line) {
        expect(json_decode($line, true, 512, JSON_THROW_ON_ERROR))->toBeArray();
    }
});

it('reports its name and content type', function (): void {
    $formatter = new SplunkHecFormatter;

    expect($formatter->name())->toBe('splunk-hec')
        ->and($formatter->contentType())->toBe('application/json');
});
