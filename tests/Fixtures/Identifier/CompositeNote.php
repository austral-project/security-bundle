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
 * Entity with two identifiers, outside of the entities of the test application.
 */
#[ORM\Entity]
class CompositeNote
{
  #[ORM\Id]
  #[ORM\Column(type: Types::STRING, length: 40)]
  public string $site = 'site';

  #[ORM\Id]
  #[ORM\Column(type: Types::STRING, length: 40)]
  public string $code = 'code';
}
