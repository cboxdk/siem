<?php

declare(strict_types=1);

namespace Cbox\Siem\Enums;

/**
 * The result of a security event. These three values are exactly the Elastic
 * Common Schema `event.outcome` vocabulary, so the mapping to ECS (and every
 * other formatter) is lossless.
 *
 * - `Success` — the action completed as the actor intended.
 * - `Failure` — the action was attempted and denied or errored.
 * - `Unknown` — the outcome is genuinely not known (never a stand-in for "we
 *   did not bother to record it" when success/failure is actually available).
 */
enum Outcome: string
{
    case Success = 'success';
    case Failure = 'failure';
    case Unknown = 'unknown';
}
