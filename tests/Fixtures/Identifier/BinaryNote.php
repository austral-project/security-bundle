<?php

/*
 * This file is part of the Austral Security Bundle package.
 *
 * (c) Austral <support@austral.dev>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Austral\SecurityBundle\Tests\Fixtures\Identifier;

use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

/**
 * Entity whose id is binary, outside of the entities of the test application.
 */
#[ORM\Entity]
class BinaryNote
{
  #[ORM\Id]
  #[ORM\Column(type: Types::BINARY, length: 16)]
  public string $id = "\x01\x02";
}
