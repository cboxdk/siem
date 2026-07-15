<?php

declare(strict_types=1);

namespace Cbox\Siem\Contracts;

use Cbox\Siem\Testing\FakeStreamSink;
use Cbox\Siem\ValueObjects\StreamTarget;

/**
 * Delivers already-formatted records to a destination. This is a **pure
 * contract**: the core ships no implementation, because every real sink needs
 * transport concerns that do not belong in a zero-dependency library — SSRF
 * egress guarding, TLS, retries, a dead-letter queue, encrypted credentials.
 * Those live in the Laravel wrapper (`cboxdk/laravel-siem`). The seam exists here
 * so application code and tests can depend on the interface, and so the
 * {@see FakeStreamSink} can stand in for a real transport
 * with no network.
 *
 * Records arrive already formatted by a {@see StreamFormatter}; the sink is
 * responsible only for framing them for its transport and shipping them to the
 * {@see StreamTarget}.
 */
interface StreamSink
{
    /**
     * Send a batch of formatted records to the given target.
     *
     * @param  iterable<int, string>  $formattedRecords  The output of a formatter,
     *                                                   one string per event.
     */
    public function send(iterable $formattedRecords, StreamTarget $target): void;
}
