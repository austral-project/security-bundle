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
use Austral\EntityBundle\Entity\Traits\EntityTimestampableTrait;
use Austral\SecurityBundle\Entity\Interfaces\GroupInterface;
use Austral\SecurityBundle\Entity\Interfaces\RoleInterface;
use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Doctrine\Common\Collections\ArrayCollection;
use Doctrine\Common\Collections\Collection;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Symfony\Component\Uid\Uuid;

/**
 * Austral Group.
 *
 * A set of roles given to its users, with those of its parents. The roles are only added: a group cannot remove an
 * inherited one.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 *
 * @extends Entity<object>
 */
#[ORM\MappedSuperclass]
abstract class Group extends Entity implements GroupInterface
{
  use EntityTimestampableTrait;

  #[ORM\Column(name: 'id', type: Types::STRING, length: 40)]
  #[ORM\Id]
  protected string $id;

  /**
   * @var Collection<int, UserInterface>
   */
  #[ORM\ManyToMany(targetEntity: UserInterface::class, mappedBy: 'groups', cascade: ['persist'])]
  protected Collection $users;

  /**
   * @var Collection<int, RoleInterface>
   */
  #[ORM\ManyToMany(targetEntity: RoleInterface::class, inversedBy: 'groups', cascade: ['persist'])]
  #[ORM\JoinTable(name: 'austral_security_role_group')]
  #[ORM\JoinColumn(name: 'group_id', referencedColumnName: 'id', onDelete: 'CASCADE')]
  #[ORM\InverseJoinColumn(name: 'role_id', referencedColumnName: 'id', onDelete: 'CASCADE')]
  protected Collection $roles;

  #[ORM\Column(name: 'name', type: Types::STRING, length: 255)]
  protected string $name = '';

  #[ORM\Column(name: 'keyname', type: Types::STRING, length: 255)]
  protected string $keyname = '';

  /**
   * Groups whose roles are inherited.
   *
   * @var Collection<int, GroupInterface>
   */
  #[ORM\ManyToMany(targetEntity: GroupInterface::class)]
  #[ORM\JoinTable(name: 'austral_security_group_parent')]
  #[ORM\JoinColumn(name: 'group_id', referencedColumnName: 'id', onDelete: 'CASCADE')]
  #[ORM\InverseJoinColumn(name: 'parent_id', referencedColumnName: 'id', onDelete: 'CASCADE')]
  protected Collection $parents;

  /**
   * An object can be shared with the group (rights by object of the admin).
   *
   * @var bool
   */
  #[ORM\Column(name: 'is_shareable', type: Types::BOOLEAN, options: ['default' => false])]
  protected bool $isShareable = false;

  /**
   * Perimeter of the users of the group, by kind (e.g. "domains" of domain-bundle): the values allowed. A kind without
   * value does not restrict them (UserScopes).
   *
   * @var array<string, list<string>>|null
   */
  #[ORM\Column(name: 'scopes', type: Types::JSON, nullable: true)]
  protected ?array $scopes = null;

  public function __construct()
  {
    parent::__construct();
    $this->id = Uuid::v4()->toRfc4122();
    $this->users = new ArrayCollection();
    $this->roles = new ArrayCollection();
    $this->parents = new ArrayCollection();
  }

  public function __toString(): string
  {
    return $this->name;
  }

  /**
   * @return array<string, mixed>
   */
  public function arrayObject(): array
  {
    return [
      'id' => $this->getId(),
      'name' => $this->getName(),
      'created' => $this->getCreated()->format('Y-m-d'),
    ];
  }

  public function addUser(UserInterface $user): self
  {
    if (!$this->users->contains($user))
    {
      $this->users->add($user);
      $user->addGroup($this);
    }

    return $this;
  }

  public function removeUser(UserInterface $user): self
  {
    if ($this->users->removeElement($user))
    {
      $user->removeGroup($this);
    }

    return $this;
  }

  /**
   * @return Collection<int, UserInterface>
   */
  public function getUsers(): Collection
  {
    return $this->users;
  }

  public function addRole(RoleInterface $role): self
  {
    if (!$this->roles->contains($role))
    {
      $this->roles->add($role);
      $role->addGroup($this);
    }

    return $this;
  }

  public function removeRole(RoleInterface $role): self
  {
    if ($this->roles->removeElement($role))
    {
      $role->removeGroup($this);
    }

    return $this;
  }

  /**
   * @return Collection<int, RoleInterface>
   */
  public function getRoles(): Collection
  {
    return $this->roles;
  }

  /**
   * {@inheritDoc}
   */
  public function getRolesArray(): array
  {
    $roles = [];
    foreach ([$this, ...$this->getAllParents()] as $group)
    {
      foreach ($group->getRoles() as $role)
      {
        $roles[$role->getRole()] = true;
      }
    }

    return array_map('strval', array_keys($roles));
  }

  /**
   * {@inheritDoc}
   */
  public function getParents(): Collection
  {
    return $this->parents;
  }

  /**
   * {@inheritDoc}
   */
  public function addParent(GroupInterface $parent): self
  {
    if ($this->parents->contains($parent))
    {
      return $this;
    }
    if ($parent === $this || \in_array($this, $parent->getAllParents(), true))
    {
      throw new \LogicException(\sprintf('The group "%s" cannot inherit from "%s", which inherits from it.', $this->name, $parent->getName()));
    }
    $this->parents->add($parent);

    return $this;
  }

  /**
   * {@inheritDoc}
   */
  public function removeParent(GroupInterface $parent): self
  {
    $this->parents->removeElement($parent);

    return $this;
  }

  /**
   * {@inheritDoc}
   */
  public function getAllParents(): array
  {
    // Two saves at the same time can still make a loop: a group already met is not read again
    $found = [spl_object_id($this) => $this];
    $groups = [$this];
    while (null !== ($group = array_shift($groups)))
    {
      foreach ($group->getParents() as $parent)
      {
        if (!isset($found[spl_object_id($parent)]))
        {
          $found[spl_object_id($parent)] = $parent;
          $groups[] = $parent;
        }
      }
    }
    unset($found[spl_object_id($this)]);

    return array_values($found);
  }

  /**
   * {@inheritDoc}
   */
  public function getIsShareable(): bool
  {
    return $this->isShareable;
  }

  /**
   * {@inheritDoc}
   */
  public function setIsShareable(bool $isShareable): self
  {
    $this->isShareable = $isShareable;

    return $this;
  }

  /**
   * {@inheritDoc}
   */
  public function getScopes(): array
  {
    return $this->scopes ?? [];
  }

  /**
   * {@inheritDoc}
   */
  public function getScope(string $kind): array
  {
    return $this->scopes[$kind] ?? [];
  }

  /**
   * {@inheritDoc}
   */
  public function setScope(string $kind, array $values): self
  {
    $values = array_values(array_unique(array_filter(array_map(strval(...), $values), static fn (string $value): bool => '' !== $value)));
    $scopes = $this->scopes ?? [];
    if ([] === $values)
    {
      unset($scopes[$kind]);
    }
    else
    {
      $scopes[$kind] = $values;
    }
    $this->scopes = [] === $scopes ? null : $scopes;

    return $this;
  }

  public function setName(string $name): self
  {
    $this->name = $name;

    return $this;
  }

  public function getName(): string
  {
    return $this->name;
  }

  public function getKeyname(): string
  {
    return $this->keyname;
  }

  public function setKeyname(string $keyname): self
  {
    $this->keyname = $keyname;

    return $this;
  }
}
