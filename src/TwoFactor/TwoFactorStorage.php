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

namespace Austral\SecurityBundle\TwoFactor;

use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\EntityManager\Interfaces\UserEntityManagerInterface;
use Doctrine\DBAL\LockMode;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\QueryBuilder;

/**
 * Austral Two Factor Storage.
 *
 * Writes the two-factor columns of a user, with conditional updates of the database and not with the entity: two
 * requests at the same time cannot use a code twice nor go over the number of attempts, and no form of the admin
 * writes these columns (the entity has no setter for them).
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class TwoFactorStorage
{
  /**
   * TwoFactorStorage constructor
   *
   * @param UserEntityManagerInterface $users
   */
  public function __construct(private readonly UserEntityManagerInterface $users)
  {
  }

  /**
   * reserveAttempt
   * Counts an attempt before the code is checked: the first one of a new interval, or one more while the limit is not
   * reached.
   *
   * @param UserInterface      $user
   * @param int                $limit
   * @param \DateTimeImmutable $now
   * @param \DateTimeImmutable $intervalStart Attempts started before are forgotten
   *
   * @return bool False when the limit is reached
   */
  public function reserveAttempt(UserInterface $user, int $limit, \DateTimeImmutable $now, \DateTimeImmutable $intervalStart): bool
  {
    $first = $this->update($user)
      ->set('root.twoFactorAttempts', '1')
      ->set('root.twoFactorAttemptsStartedAt', ':now')
      ->andWhere('root.twoFactorAttemptsStartedAt IS NULL OR root.twoFactorAttemptsStartedAt <= :intervalStart')
      ->setParameter('now', $now, Types::DATETIME_IMMUTABLE)
      ->setParameter('intervalStart', $intervalStart, Types::DATETIME_IMMUTABLE);
    if ($this->execute($user, $first))
    {
      return true;
    }

    return $this->execute($user, $this->update($user)
      ->set('root.twoFactorAttempts', 'root.twoFactorAttempts + 1')
      ->andWhere('root.twoFactorAttempts < :limit')
      ->setParameter('limit', $limit));
  }

  /**
   * clearAttempts
   *
   * @param UserInterface $user
   *
   * @return void
   */
  public function clearAttempts(UserInterface $user): void
  {
    $this->execute($user, $this->update($user)
      ->set('root.twoFactorAttempts', '0')
      ->set('root.twoFactorAttemptsStartedAt', 'NULL'));
  }

  /**
   * saveEmailCode
   * Replaces the code sent by email, unless the previous one was sent too recently.
   *
   * @param UserInterface      $user
   * @param string             $hash
   * @param \DateTimeImmutable $expiresAt
   * @param \DateTimeImmutable $previousExpiresAt A previous code that expires later is too recent
   *
   * @return bool False when the previous code is kept
   */
  public function saveEmailCode(UserInterface $user, string $hash, \DateTimeImmutable $expiresAt, \DateTimeImmutable $previousExpiresAt): bool
  {
    return $this->execute($user, $this->update($user)
      ->set('root.twoFactorEmailCodeHash', ':hash')
      ->set('root.twoFactorEmailCodeExpiresAt', ':expiresAt')
      ->andWhere('root.twoFactorEmailCodeExpiresAt IS NULL OR root.twoFactorEmailCodeExpiresAt <= :previousExpiresAt')
      ->setParameter('hash', $hash)
      ->setParameter('expiresAt', $expiresAt, Types::DATETIME_IMMUTABLE)
      ->setParameter('previousExpiresAt', $previousExpiresAt, Types::DATETIME_IMMUTABLE));
  }

  /**
   * useEmailCode
   *
   * @param UserInterface      $user
   * @param string             $hash
   * @param \DateTimeImmutable $now
   *
   * @return bool False when the code is wrong, expired or already used
   */
  public function useEmailCode(UserInterface $user, string $hash, \DateTimeImmutable $now): bool
  {
    return $this->execute($user, $this->update($user)
      ->set('root.twoFactorEmailCodeHash', 'NULL')
      ->set('root.twoFactorEmailCodeExpiresAt', 'NULL')
      ->andWhere('root.twoFactorEmailCodeHash = :hash')
      ->andWhere('root.twoFactorEmailCodeExpiresAt > :now')
      ->setParameter('hash', $hash)
      ->setParameter('now', $now, Types::DATETIME_IMMUTABLE));
  }

  /**
   * useTotpStep
   *
   * @param UserInterface $user
   * @param int           $step Time step of the code (30 seconds)
   *
   * @return bool False when this code or a later one was already used
   */
  public function useTotpStep(UserInterface $user, int $step): bool
  {
    return $this->execute($user, $this->update($user)
      ->set('root.twoFactorTotpStep', ':step')
      ->andWhere('root.twoFactorTotpStep IS NULL OR root.twoFactorTotpStep < :step')
      ->setParameter('step', $step, Types::INTEGER));
  }

  /**
   * useRecoveryCode
   * The row of the user is locked while its code is removed.
   *
   * @param UserInterface $user
   * @param string        $hash
   *
   * @return bool False when the code is wrong or already used
   */
  public function useRecoveryCode(UserInterface $user, string $hash): bool
  {
    $used = $this->users->getDoctrineEntityManager()->getConnection()->transactional(function () use ($user, $hash): bool {
      $row = $this->users->getDoctrineEntityManager()->createQueryBuilder()
        ->select('root.twoFactorRecoveryCodes AS codes')
        ->from($this->userClass(), 'root')
        ->where('root.id = :id')
        ->setParameter('id', $user->getId())
        ->getQuery()
        ->setLockMode(LockMode::PESSIMISTIC_WRITE)
        ->getOneOrNullResult();
      $codes = \is_array($row) && \is_array($row['codes'] ?? null) ? $row['codes'] : [];
      $left = array_values(array_filter($codes, static fn (mixed $code): bool => !\is_string($code) || !hash_equals($code, $hash)));
      if (\count($left) === \count($codes))
      {
        return false;
      }

      return 1 === $this->update($user)
        ->set('root.twoFactorRecoveryCodes', ':codes')
        ->setParameter('codes', $left, Types::JSON)
        ->getQuery()
        ->execute();
    });
    $this->refresh($user);

    return $used;
  }

  /**
   * savePendingSecret
   *
   * @param UserInterface $user
   * @param string        $secret Encrypted
   *
   * @return void
   */
  public function savePendingSecret(UserInterface $user, string $secret): void
  {
    $this->execute($user, $this->update($user)
      ->set('root.twoFactorPendingSecret', ':secret')
      ->setParameter('secret', $secret));
  }

  /**
   * enable
   * The new method replaces the previous one; the trusted devices are forgotten (new version).
   *
   * @param UserInterface      $user
   * @param string             $method
   * @param string|null        $secret        Encrypted
   * @param list<string>       $recoveryCodes Fingerprints
   * @param \DateTimeImmutable $now
   *
   * @return void
   */
  public function enable(UserInterface $user, string $method, ?string $secret, array $recoveryCodes, \DateTimeImmutable $now): void
  {
    $this->execute($user, $this->update($user)
      ->set('root.twoFactorMethod', ':method')
      ->set('root.twoFactorSecret', ':secret')
      ->set('root.twoFactorPendingSecret', 'NULL')
      ->set('root.twoFactorEnabledAt', ':now')
      ->set('root.twoFactorRecoveryCodes', ':codes')
      ->set('root.twoFactorVersion', ':version')
      ->setParameter('method', $method)
      ->setParameter('secret', $secret, Types::STRING)
      ->setParameter('now', $now, Types::DATETIME_IMMUTABLE)
      ->setParameter('codes', $recoveryCodes, Types::JSON)
      ->setParameter('version', $this->newVersion()));
  }

  /**
   * disable
   *
   * @param UserInterface $user
   *
   * @return void
   */
  public function disable(UserInterface $user): void
  {
    $queryBuilder = $this->update($user)
      ->set('root.twoFactorVersion', ':version')
      ->set('root.twoFactorAttempts', '0')
      ->setParameter('version', $this->newVersion());
    foreach (['Method', 'Secret', 'PendingSecret', 'EnabledAt', 'RecoveryCodes', 'EmailCodeHash', 'EmailCodeExpiresAt', 'AttemptsStartedAt', 'TotpStep'] as $field)
    {
      $queryBuilder->set("root.twoFactor{$field}", 'NULL');
    }
    $this->execute($user, $queryBuilder);
  }

  /**
   * forgetTrustedDevices
   *
   * @param UserInterface $user
   *
   * @return void
   */
  public function forgetTrustedDevices(UserInterface $user): void
  {
    $this->execute($user, $this->update($user)
      ->set('root.twoFactorVersion', ':version')
      ->setParameter('version', $this->newVersion()));
  }

  /**
   * saveRecoveryCodes
   *
   * @param UserInterface $user
   * @param list<string>  $recoveryCodes Fingerprints
   *
   * @return void
   */
  public function saveRecoveryCodes(UserInterface $user, array $recoveryCodes): void
  {
    $this->execute($user, $this->update($user)
      ->set('root.twoFactorRecoveryCodes', ':codes')
      ->setParameter('codes', $recoveryCodes, Types::JSON));
  }

  /**
   * newVersion
   * Random and not incremented: the trusted device of an account is never the one of another account that takes its
   * username.
   *
   * @return int
   */
  private function newVersion(): int
  {
    return random_int(1, 2147483647);
  }

  /**
   * update
   *
   * @param UserInterface $user
   *
   * @return QueryBuilder
   */
  private function update(UserInterface $user): QueryBuilder
  {
    return $this->users->getDoctrineEntityManager()->createQueryBuilder()
      ->update($this->userClass(), 'root')
      ->where('root.id = :id')
      ->setParameter('id', $user->getId());
  }

  /**
   * execute
   *
   * @param UserInterface $user
   * @param QueryBuilder  $queryBuilder
   *
   * @return bool True when the row was changed
   */
  private function execute(UserInterface $user, QueryBuilder $queryBuilder): bool
  {
    $changed = 1 === $queryBuilder->getQuery()->execute();
    $this->refresh($user);

    return $changed;
  }

  /**
   * refresh
   * The entity gets the values written in the database.
   *
   * @param UserInterface $user
   *
   * @return void
   */
  private function refresh(UserInterface $user): void
  {
    if ($this->users->getDoctrineEntityManager()->contains($user))
    {
      $this->users->getDoctrineEntityManager()->refresh($user);
    }
  }

  /**
   * userClass
   *
   * @return class-string
   *
   * @throws \LogicException when the entity manager of the users has no class
   */
  private function userClass(): string
  {
    return $this->users->getClass() ?? throw new \LogicException('The entity manager of the users has no class.');
  }
}
