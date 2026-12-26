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

namespace Austral\SecurityBundle\EntityManager\Interfaces;

use Austral\EntityBundle\EntityManager\EntityManagerORMInterface;
use Austral\SecurityBundle\Entity\Interfaces\UserInterface;

/**
 * Austral User Entity Manager Interface.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 *
 * @extends EntityManagerORMInterface<object>
 */
interface UserEntityManagerInterface extends EntityManagerORMInterface
{
  /**
   * @param array<string, mixed> $values
   *
   * @return UserInterface
   */
  public function create(array $values = []): UserInterface;

  public function retrieveByEmail(string $email): ?UserInterface;

  public function retrieveByLogin(string $login): ?UserInterface;

  /**
   * retrieveLoginConflict
   * Another user whose id, email or username is this value, compared trimmed and case insensitive.
   *
   * @param string $value     A username or an email
   * @param string $excludeId Id of the user who has this value, empty for a value that belongs to nobody yet
   *
   * @return UserInterface|null
   */
  public function retrieveLoginConflict(string $value, string $excludeId): ?UserInterface;

  public function retrieveUserById(string $id): ?UserInterface;

  public function retrieveByPasswordResetSelector(string $selector): ?UserInterface;

  /**
   * Saves the user: its plain password, when given, is hashed by the PasswordListener.
   */
  public function updateUser(UserInterface $user, bool $andFlush = true): self;
}
