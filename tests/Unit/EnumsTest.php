<?php

declare(strict_types=1);

use Cbox\Siem\Enums\EventCategory;
use Cbox\Siem\Enums\Outcome;
use Cbox\Siem\Enums\Severity;

it('maps every category to a valid ECS event.category keyword', function (): void {
    $allowed = [
        'authentication', 'configuration', 'iam', 'session', 'threat',
    ];

    foreach (EventCategory::cases() as $category) {
        expect($category->ecsCategory())->toBeIn($allowed);
    }
});

it('maps categories to their documented ECS keyword', function (): void {
    expect(EventCategory::Authentication->ecsCategory())->toBe('authentication')
        ->and(EventCategory::Authorization->ecsCategory())->toBe('iam')
        ->and(EventCategory::Iam->ecsCategory())->toBe('iam')
        ->and(EventCategory::Configuration->ecsCategory())->toBe('configuration')
        ->and(EventCategory::Session->ecsCategory())->toBe('session')
        ->and(EventCategory::Threat->ecsCategory())->toBe('threat')
        ->and(EventCategory::Audit->ecsCategory())->toBe('configuration');
});

it('maps severity to a CEF integer within 0-10', function (): void {
    foreach (Severity::cases() as $severity) {
        expect($severity->cef())->toBeGreaterThanOrEqual(0)->toBeLessThanOrEqual(10);
    }

    expect(Severity::Info->cef())->toBe(1)
        ->and(Severity::Critical->cef())->toBe(10);
});

it('maps severity to a numeric syslog level within 0-7', function (): void {
    foreach (Severity::cases() as $severity) {
        expect($severity->syslogLevel())->toBeGreaterThanOrEqual(0)->toBeLessThanOrEqual(7);
    }

    expect(Severity::Critical->syslogLevel())->toBe(2)
        ->and(Severity::Info->syslogLevel())->toBe(6);
});

it('exposes the ECS outcome vocabulary verbatim', function (): void {
    expect(array_map(static fn (Outcome $o): string => $o->value, Outcome::cases()))
        ->toBe(['success', 'failure', 'unknown']);
});
