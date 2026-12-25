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

namespace Austral\SecurityBundle\Tests\Fixtures\Entity;

use Austral\EntityBundle\Entity\Entity;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Symfony\Component\Uid\Uuid;

/**
 * Entity of the test module "note", for the object rights: id given by the application.
 *
 * @extends Entity<object>
 */
#[ORM\Table(name: 'test_note')]
#[ORM\Entity(repositoryClass: NoteRepository::class)]
class Note extends Entity implements \Stringable
{
  #[ORM\Id]
  #[ORM\Column(type: Types::STRING, length: 40)]
  protected string $id;

  #[ORM\Column(type: Types::STRING, length: 255)]
  protected string $name = '';

  public function __construct()
  {
    parent::__construct();
    $this->id = Uuid::v4()->toRfc4122();
  }

  public function __toString(): string
  {
    return $this->name;
  }

  public function getName(): string
  {
    return $this->name;
  }

  public function setName(?string $name): static
  {
    $this->name = (string) $name;

    return $this;
  }
}
