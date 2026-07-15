<?php

declare(strict_types=1);

namespace Cbox\Siem\ValueObjects;

/**
 * A principal in a security event — either the **actor** (who did it) or the
 * **target** (what it was done to). It is deliberately just a `type` + `id` pair
 * so it stays transport- and domain-neutral: `type` is the caller's own noun
 * (`user`, `service`, `api-key`, `session`, `tenant`, …) and `id` is the stable
 * identifier for that principal.
 */
final readonly class Party
{
    public function __construct(
        public string $type,
        public string $id,
    ) {}

    /**
     * A readable constructor: `Party::of('user', '42')`.
     */
    public static function of(string $type, string $id): self
    {
        return new self($type, $id);
    }
}
