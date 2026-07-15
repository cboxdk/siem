<?php

declare(strict_types=1);

namespace Cbox\Siem\Enums;

use Cbox\Siem\ValueObjects\SiemEvent;

/**
 * How serious a security event is. The scale is deliberately small and maps
 * cleanly onto the two numeric/keyword vocabularies the formatters need:
 *
 * - **CEF severity** — an integer 0–10 in the CEF header (0–3 low, 4–6 medium,
 *   7–8 high, 9–10 very high). {@see self::cef()}.
 * - **ECS `log.level`** — a syslog-style keyword. {@see self::logLevel()}.
 *
 * A {@see SiemEvent} carries a severity so the CEF header
 * (which requires one) and `log.level` are populated deterministically rather
 * than guessed by the formatter.
 */
enum Severity: string
{
    case Info = 'info';
    case Low = 'low';
    case Medium = 'medium';
    case High = 'high';
    case Critical = 'critical';

    /**
     * The CEF header severity, an integer 0–10.
     */
    public function cef(): int
    {
        return match ($this) {
            self::Info => 1,
            self::Low => 3,
            self::Medium => 5,
            self::High => 7,
            self::Critical => 10,
        };
    }

    /**
     * The Elastic Common Schema `log.level` keyword (syslog severity names).
     */
    public function logLevel(): string
    {
        return match ($this) {
            self::Info => 'informational',
            self::Low => 'notice',
            self::Medium => 'warning',
            self::High => 'error',
            self::Critical => 'critical',
        };
    }

    /**
     * The numeric syslog severity (RFC 5424 / RFC 3164) used by GELF's `level`
     * field: 2 = critical, 3 = error, 4 = warning, 5 = notice, 6 = informational.
     */
    public function syslogLevel(): int
    {
        return match ($this) {
            self::Info => 6,
            self::Low => 5,
            self::Medium => 4,
            self::High => 3,
            self::Critical => 2,
        };
    }
}
