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
 * Austral Object Right Interface.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 *
 * @extends EntityInterface<object>
 */
interface ObjectRightInterface extends EntityInterface
{
  /**
   * getModule
   * Security key of the admin module where the right was created. For information: the right is the one of the object,
   * the same in every module of its class.
   *
   * @return string
   */
  public function getModule(): string;

  /**
   * setModule
   *
   * @param string $module
   *
   * @return self
   */
  public function setModule(string $module): self;

  /**
   * getObjectClass
   *
   * @return string Class of the entity, the root one of an inheritance
   */
  public function getObjectClass(): string;

  /**
   * setObjectClass
   *
   * @param string $objectClass
   *
   * @return self
   */
  public function setObjectClass(string $objectClass): self;

  /**
   * getObjectId
   *
   * @return string
   */
  public function getObjectId(): string;

  /**
   * setObjectId
   *
   * @param string $objectId
   *
   * @return self
   */
  public function setObjectId(string $objectId): self;

  /**
   * getOwner
   *
   * @return UserInterface|null
   */
  public function getOwner(): ?UserInterface;

  /**
   * setOwner
   *
   * @param UserInterface|null $owner
   *
   * @return self
   */
  public function setOwner(?UserInterface $owner): self;

  /**
   * getGroups
   *
   * @return Collection<int, GroupInterface>
   */
  public function getGroups(): Collection;

  /**
   * addGroup
   *
   * @param GroupInterface $group
   *
   * @return self
   */
  public function addGroup(GroupInterface $group): self;

  /**
   * removeGroup
   *
   * @param GroupInterface $group
   *
   * @return self
   */
  public function removeGroup(GroupInterface $group): self;

  /**
   * setGroups
   * The groups given replace the ones of the right.
   *
   * @param iterable<GroupInterface> $groups
   *
   * @return self
   */
  public function setGroups(iterable $groups): self;
}
