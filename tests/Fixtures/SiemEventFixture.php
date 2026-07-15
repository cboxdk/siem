<?php

declare(strict_types=1);

namespace Cbox\Siem\Tests\Fixtures;

use Cbox\Siem\Enums\EventCategory;
use Cbox\Siem\Enums\Outcome;
use Cbox\Siem\Enums\Severity;
use Cbox\Siem\ValueObjects\Party;
use Cbox\Siem\ValueObjects\SiemEvent;
use DateTimeImmutable;

/**
 * Shared, deterministic {@see SiemEvent} builders for the formatter tests, kept
 * under `tests/Fixtures` so PHPStan (level max) type-checks the construction the
 * suite relies on.
 */
final class SiemEventFixture
{
    /**
     * A fully-populated event: actor, target, source IP, message, and a mixed
     * (string/int/bool) context bag. Fixed timestamp for byte-stable output.
     */
    public static function full(): SiemEvent
    {
        return new SiemEvent(
            id: 'evt_01HZX',
            occurredAt: new DateTimeImmutable('2026-07-15T12:34:56.789+00:00'),
            action: 'user-login',
            category: EventCategory::Authentication,
            outcome: Outcome::Success,
            severity: Severity::Medium,
            actor: new Party('user', '42'),
            target: new Party('session', 'sess_9'),
            sourceIp: '203.0.113.7',
            message: 'User 42 signed in',
            context: ['method' => 'password', 'attempts' => 1, 'mfa' => true],
        );
    }

    /**
     * A minimal event: only the required fields, everything optional omitted.
     */
    public static function minimal(): SiemEvent
    {
        return new SiemEvent(
            id: 'evt_min',
            occurredAt: new DateTimeImmutable('2026-07-15T12:34:56.789+00:00'),
            action: 'config-changed',
            category: EventCategory::Configuration,
            outcome: Outcome::Unknown,
        );
    }

    /**
     * An adversarial event whose action, message, and a context value each carry
     * every CEF metacharacter — a pipe, an equals, a backslash, and CR/LF — so
     * the escaping guarantees can be proven against a real injection attempt.
     */
    public static function cefInjection(): SiemEvent
    {
        $payload = "a|b=c\\d\r\nfoo=bar";

        return new SiemEvent(
            id: 'evt_inj',
            occurredAt: new DateTimeImmutable('2026-07-15T12:34:56.789+00:00'),
            action: $payload,
            category: EventCategory::Threat,
            outcome: Outcome::Failure,
            severity: Severity::Critical,
            message: $payload,
            context: ['note' => $payload],
        );
    }
}
