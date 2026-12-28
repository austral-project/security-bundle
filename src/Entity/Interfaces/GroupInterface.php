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

namespace Austral\SecurityBundle\Entity\Interfaces;

use Austral\Contracts\Entity\EntityInterface;
use Doctrine\Common\Collections\Collection;

/**
 * Austral Group Interface.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 *
 * @extends EntityInterface<object>
 */
interface GroupInterface extends EntityInterface
{
  public function addUser(UserInterface $user): self;

  public function removeUser(UserInterface $user): self;

  /**
   * @return Collection<int, UserInterface>
   */
  public function getUsers(): Collection;

  public function addRole(RoleInterface $role): self;

  public function removeRole(RoleInterface $role): self;

  /**
   * @return Collection<int, RoleInterface>
   */
  public function getRoles(): Collection;

  /**
   * getRolesArray
   *
   * @return list<string> Names of the roles of the group and of its parents
   */
  public function getRolesArray(): array;

  /**
   * getParents
   *
   * @return Collection<int, GroupInterface> Groups whose roles are inherited
   */
  public function getParents(): Collection;

  /**
   * addParent
   *
   * @param GroupInterface $parent
   *
   * @return self
   *
   * @throws \LogicException when the parent is the group itself or one that inherits from it
   */
  public function addParent(self $parent): self;

  /**
   * removeParent
   *
   * @param GroupInterface $parent
   *
   * @return self
   */
  public function removeParent(self $parent): self;

  /**
   * getAllParents
   *
   * @return list<GroupInterface> The parents, their own parents..., each one once, without the group itself
   */
  public function getAllParents(): array;

  /**
   * getIsShareable
   *
   * @return bool True when an object can be shared with the group (rights by object of the admin)
   */
  public function getIsShareable(): bool;

  /**
   * setIsShareable
   *
   * @param bool $isShareable
   *
   * @return self
   */
  public function setIsShareable(bool $isShareable): self;

  /**
   * getScopes
   *
   * @return array<string, list<string>> Perimeter of the users of the group, by kind (e.g. "domains")
   */
  public function getScopes(): array;

  /**
   * getScope
   *
   * @param string $kind E.g. "domains"
   *
   * @return list<string> The values allowed, empty when the kind does not restrict the users of the group
   */
  public function getScope(string $kind): array;

  /**
   * setScope
   * Empty values remove the kind: it does not restrict the users of the group any more.
   *
   * @param string                  $kind   E.g. "domains"
   * @param array<array-key, mixed> $values
   *
   * @return self
   */
  public function setScope(string $kind, array $values): self;

  public function setName(string $name): self;

  public function getName(): string;

  public function getKeyname(): string;

  public function setKeyname(string $keyname): self;
}
