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

namespace Austral\SecurityBundle\Entity;

use Austral\EntityBundle\Entity\Entity;
use Austral\SecurityBundle\Entity\Interfaces\GroupInterface;
use Austral\SecurityBundle\Entity\Interfaces\ObjectRightInterface;
use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Doctrine\Common\Collections\ArrayCollection;
use Doctrine\Common\Collections\Collection;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Symfony\Component\Uid\Uuid;

/**
 * Austral Object Right.
 *
 * Who works on one object of an admin module with the object rights enabled: its owner and the users of its groups. One
 * right by object (class and id, no foreign key: any entity). It gives no role: the rights of the module are still
 * needed.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 *
 * @extends Entity<object>
 */
#[ORM\MappedSuperclass]
abstract class ObjectRight extends Entity implements ObjectRightInterface
{
  /**
   * @var string
   */
  #[ORM\Column(name: 'id', type: Types::STRING, length: 40)]
  #[ORM\Id]
  protected string $id;

  /**
   * @var string
   */
  #[ORM\Column(name: 'module', type: Types::STRING, length: 255)]
  protected string $module = '';

  /**
   * @var string
   */
  #[ORM\Column(name: 'object_class', type: Types::STRING, length: 255)]
  protected string $objectClass = '';

  /**
   * @var string
   */
  #[ORM\Column(name: 'object_id', type: Types::STRING, length: 255)]
  protected string $objectId = '';

  /**
   * @var UserInterface|null
   */
  #[ORM\ManyToOne(targetEntity: UserInterface::class)]
  #[ORM\JoinColumn(name: 'owner_id', referencedColumnName: 'id', nullable: true, onDelete: 'SET NULL')]
  protected ?UserInterface $owner = null;

  /**
   * @var Collection<int, GroupInterface>
   */
  #[ORM\ManyToMany(targetEntity: GroupInterface::class)]
  #[ORM\JoinTable(name: 'austral_security_object_right_group')]
  #[ORM\JoinColumn(name: 'object_right_id', referencedColumnName: 'id', onDelete: 'CASCADE')]
  #[ORM\InverseJoinColumn(name: 'group_id', referencedColumnName: 'id', onDelete: 'CASCADE')]
  protected Collection $groups;

  /**
   * ObjectRight constructor
   */
  public function __construct()
  {
    parent::__construct();
    $this->id = Uuid::v4()->toRfc4122();
    $this->groups = new ArrayCollection();
  }

  /**
   * {@inheritDoc}
   */
  public function __toString(): string
  {
    return $this->objectClass.'#'.$this->objectId;
  }

  /**
   * arrayObject
   *
   * @return array<string, mixed>
   */
  public function arrayObject(): array
  {
    return [
      'id' => $this->getId(),
      'module' => $this->module,
      'objectClass' => $this->objectClass,
      'objectId' => $this->objectId,
      'owner' => $this->owner?->getId(),
      'groups' => array_map(static fn (GroupInterface $group): string => $group->getId(), array_values($this->groups->toArray())),
    ];
  }

  /**
   * {@inheritDoc}
   */
  public function getModule(): string
  {
    return $this->module;
  }

  /**
   * {@inheritDoc}
   */
  public function setModule(string $module): self
  {
    $this->module = $module;

    return $this;
  }

  /**
   * {@inheritDoc}
   */
  public function getObjectClass(): string
  {
    return $this->objectClass;
  }

  /**
   * {@inheritDoc}
   */
  public function setObjectClass(string $objectClass): self
  {
    $this->objectClass = $objectClass;

    return $this;
  }

  /**
   * {@inheritDoc}
   */
  public function getObjectId(): string
  {
    return $this->objectId;
  }

  /**
   * {@inheritDoc}
   */
  public function setObjectId(string $objectId): self
  {
    $this->objectId = $objectId;

    return $this;
  }

  /**
   * {@inheritDoc}
   */
  public function getOwner(): ?UserInterface
  {
    return $this->owner;
  }

  /**
   * {@inheritDoc}
   */
  public function setOwner(?UserInterface $owner): self
  {
    $this->owner = $owner;

    return $this;
  }

  /**
   * {@inheritDoc}
   */
  public function getGroups(): Collection
  {
    return $this->groups;
  }

  /**
   * {@inheritDoc}
   */
  public function addGroup(GroupInterface $group): self
  {
    if (!$this->groups->contains($group))
    {
      $this->groups->add($group);
    }

    return $this;
  }

  /**
   * {@inheritDoc}
   */
  public function removeGroup(GroupInterface $group): self
  {
    $this->groups->removeElement($group);

    return $this;
  }

  /**
   * {@inheritDoc}
   */
  public function setGroups(iterable $groups): self
  {
    $groups = \is_array($groups) ? $groups : iterator_to_array($groups, false);
    foreach ($this->groups->toArray() as $group)
    {
      if (!\in_array($group, $groups, true))
      {
        $this->removeGroup($group);
      }
    }
    foreach ($groups as $group)
    {
      $this->addGroup($group);
    }

    return $this;
  }
}
