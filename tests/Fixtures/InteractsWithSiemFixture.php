<?php

declare(strict_types=1);

namespace Cbox\Siem\Tests\Fixtures;

use Cbox\Siem\Testing\InteractsWithSiem;

/**
 * A composition site for {@see InteractsWithSiem} so PHPStan (which does not
 * analyse the Pest test files) still type-checks the trait against a concrete
 * host class.
 */
class InteractsWithSiemFixture
{
    use InteractsWithSiem;
}
