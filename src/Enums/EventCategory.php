<?php

declare(strict_types=1);

namespace Cbox\Siem\Enums;

/**
 * The kind of security event, as a normalized domain vocabulary. The stored
 * value (e.g. `authentication`) is what CEF and the generic JSON formatter emit
 * verbatim; {@see self::ecsCategory()} maps each case onto a valid Elastic Common
 * Schema `event.category` keyword.
 *
 * ECS does not define an `audit` category, so {@see self::Audit} maps to the
 * nearest valid ECS keyword (`configuration`) while the exact domain value is
 * always preserved (in ECS under `cbox.category`), so nothing is lost in
 * translation.
 */
enum EventCategory: string
{
    case Authentication = 'authentication';
    case Authorization = 'authorization';
    case Iam = 'iam';
    case Configuration = 'configuration';
    case Session = 'session';
    case Threat = 'threat';
    case Audit = 'audit';

    /**
     * The best-fit Elastic Common Schema `event.category` keyword. Every value
     * returned here is a member of the ECS `event.category` allowed set, so an
     * Elasticsearch ingest pipeline accepts it without a mapping conflict.
     */
    public function ecsCategory(): string
    {
        return match ($this) {
            self::Authentication => 'authentication',
            self::Authorization, self::Iam => 'iam',
            self::Configuration, self::Audit => 'configuration',
            self::Session => 'session',
            self::Threat => 'threat',
        };
    }
}
