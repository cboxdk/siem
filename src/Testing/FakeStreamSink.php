<?php

declare(strict_types=1);

namespace Cbox\Siem\Testing;

use Cbox\Siem\Contracts\StreamSink;
use Cbox\Siem\ValueObjects\StreamTarget;
use RuntimeException;

/**
 * An in-memory {@see StreamSink} for tests: it captures every batch of formatted
 * records (with the {@see StreamTarget} they were sent to) instead of shipping
 * them anywhere, so a test can assert what would have been streamed without any
 * network. This is the dogfooded stand-in for the real (Laravel-wrapper) sink.
 */
final class FakeStreamSink implements StreamSink
{
    /** @var list<array{target: StreamTarget, records: list<string>}> */
    private array $batches = [];

    public function send(iterable $formattedRecords, StreamTarget $target): void
    {
        $records = [];
        foreach ($formattedRecords as $record) {
            $records[] = $record;
        }

        $this->batches[] = ['target' => $target, 'records' => $records];
    }

    /**
     * Every batch captured, in order.
     *
     * @return list<array{target: StreamTarget, records: list<string>}>
     */
    public function batches(): array
    {
        return $this->batches;
    }

    /**
     * Every formatted record captured, flattened across all batches, in order.
     *
     * @return list<string>
     */
    public function records(): array
    {
        return array_merge(...array_map(
            static fn (array $batch): array => $batch['records'],
            $this->batches,
        ));
    }

    /**
     * Assert exactly `$expected` batches were sent.
     *
     * @throws RuntimeException when the count differs
     */
    public function assertBatchCount(int $expected): void
    {
        $actual = count($this->batches);

        if ($actual !== $expected) {
            throw new RuntimeException("Expected {$expected} batch(es) to be sent, but {$actual} were.");
        }
    }

    /**
     * Assert nothing was ever sent.
     *
     * @throws RuntimeException when at least one batch was sent
     */
    public function assertNothingSent(): void
    {
        if ($this->batches !== []) {
            throw new RuntimeException('Expected nothing to be sent, but at least one batch was.');
        }
    }

    /**
     * Assert at least one captured record satisfies the predicate.
     *
     * @param  callable(string): bool  $predicate
     *
     * @throws RuntimeException when no record matches
     */
    public function assertSent(callable $predicate): void
    {
        foreach ($this->records() as $record) {
            if ($predicate($record)) {
                return;
            }
        }

        throw new RuntimeException('Expected a sent record to match the predicate, but none did.');
    }

    /**
     * Assert at least one batch was sent to a target with the given logical name.
     *
     * @throws RuntimeException when no batch targeted that name
     */
    public function assertSentTo(string $targetName): void
    {
        foreach ($this->batches as $batch) {
            if ($batch['target']->name === $targetName) {
                return;
            }
        }

        throw new RuntimeException("Expected a batch to be sent to target [{$targetName}], but none was.");
    }
}
