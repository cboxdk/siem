<?php

declare(strict_types=1);

use Cbox\Siem\Formatters\JsonFormatter;
use Cbox\Siem\Testing\InteractsWithSiem;
use Cbox\Siem\ValueObjects\StreamTarget;

uses(InteractsWithSiem::class);

it('captures streamed records with the dogfooded fake sink and trait', function (): void {
    $sink = $this->fakeSiemSink();
    $formatter = new JsonFormatter;

    $records = array_map(
        $formatter->format(...),
        [
            $this->siemEvent(id: 'a', message: 'first'),
            $this->siemEvent(id: 'b', message: 'second'),
        ],
    );

    $sink->send($records, new StreamTarget('splunk-prod', 'opaque-endpoint', ['index' => 'audit']));

    $sink->assertBatchCount(1);
    $sink->assertSentTo('splunk-prod');
    $sink->assertSent(fn (string $record): bool => str_contains($record, 'second'));

    expect($sink->records())->toHaveCount(2)
        ->and($sink->batches()[0]['target']->options)->toBe(['index' => 'audit']);
});

it('asserts nothing was sent when the sink is untouched', function (): void {
    $sink = $this->fakeSiemSink();
    $sink->assertNothingSent();

    expect($sink->records())->toBe([])->and($sink->batches())->toBe([]);
});

it('treats the target endpoint as opaque transport-neutral data', function (): void {
    $target = new StreamTarget('syslog', 'host.internal:514', ['facility' => 'local0']);

    expect($target->name)->toBe('syslog')
        ->and($target->endpoint)->toBe('host.internal:514')
        ->and($target->options)->toBe(['facility' => 'local0']);
});
