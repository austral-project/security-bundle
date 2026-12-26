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

namespace Austral\SecurityBundle\Listener;

use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\Exception\LoginConflictException;
use Austral\SecurityBundle\Repository\UserRepository;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Event\OnFlushEventArgs;

/**
 * Austral Login Conflict Listener.
 *
 * Last check before the database, whatever saves the user (form, command, API, import): a username or an email that is new
 * or changed must not be the id, the email or the username of another account, compared trimmed and case insensitive. The
 * forms and the command refuse it before, with a message (UniqueLogin). The users of the same flush are compared with
 * their values in memory, the other ones with the database. A conflict saved before this check does not stop the other
 * changes of the user.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class LoginConflictListener
{
  /**
   * onFlush
   *
   * @param OnFlushEventArgs $args
   *
   * @return void
   *
   * @throws LoginConflictException when a username or an email is the login or the id of another account
   */
  public function onFlush(OnFlushEventArgs $args): void
  {
    $entityManager = $args->getObjectManager();
    $unitOfWork = $entityManager->getUnitOfWork();
    $checked = [];
    foreach ($unitOfWork->getScheduledEntityInsertions() as $entity)
    {
      if ($entity instanceof UserInterface)
      {
        $checked[] = [$entity, $this->values($entity, ['username', 'email'])];
      }
    }
    foreach ($unitOfWork->getScheduledEntityUpdates() as $entity)
    {
      if ($entity instanceof UserInterface)
      {
        $checked[] = [$entity, $this->values($entity, array_intersect(['username', 'email'], array_keys($unitOfWork->getEntityChangeSet($entity))))];
      }
    }
    if ([] === $checked)
    {
      return;
    }
    // The users of this flush (also those deleted) are compared with their values in memory, not with the database
    $flushed = [];
    foreach ($checked as [$user])
    {
      $flushed[$user->getId()] = $user;
    }
    foreach ($unitOfWork->getScheduledEntityDeletions() as $entity)
    {
      if ($entity instanceof UserInterface)
      {
        $flushed[$entity->getId()] = null;
      }
    }
    foreach ($checked as [$user, $values])
    {
      foreach ($flushed as $id => $other)
      {
        if ((string) $id !== $user->getId() && null !== $other && [] !== array_intersect($values, $this->values($other, ['id', 'username', 'email'])))
        {
          throw new LoginConflictException($user->getId());
        }
      }
      foreach ($values as $value)
      {
        $conflict = $this->repository($entityManager, $user)->retrieveLoginConflict($value, $user->getId());
        if (null !== $conflict && !\array_key_exists($conflict->getId(), $flushed))
        {
          throw new LoginConflictException($user->getId());
        }
      }
    }
  }

  /**
   * values
   *
   * @param UserInterface $user
   * @param array<string> $fields id, username or email
   *
   * @return list<string> The values of these fields, trimmed and in lowercase, without the empty ones
   */
  private function values(UserInterface $user, array $fields): array
  {
    $values = [];
    foreach ($fields as $field)
    {
      $value = match ($field)
      {
        'id' => $user->getId(),
        'username' => $user->getUsername(),
        default => $user->getEmail(),
      };
      $value = mb_strtolower(trim($value));
      if ('' !== $value)
      {
        $values[] = $value;
      }
    }

    return array_values(array_unique($values));
  }

  /**
   * repository
   *
   * @param EntityManagerInterface $entityManager
   * @param UserInterface          $user
   *
   * @return UserRepository
   *
   * @throws \LogicException when the repository of the user class does not extend UserRepository
   */
  private function repository(EntityManagerInterface $entityManager, UserInterface $user): UserRepository
  {
    $repository = $entityManager->getRepository($user::class);
    if (!$repository instanceof UserRepository)
    {
      throw new \LogicException(\sprintf('The repository of the user class "%s" must extend "%s".', $user::class, UserRepository::class));
    }

    return $repository;
  }
}
