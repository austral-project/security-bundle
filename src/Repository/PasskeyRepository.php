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

namespace Austral\SecurityBundle\Repository;

use Austral\EntityBundle\Repository\EntityRepository;
use Austral\SecurityBundle\Entity\Interfaces\PasskeyInterface;
use Doctrine\DBAL\Types\Types;

/**
 * Austral Passkey Repository.
 *
 * @extends EntityRepository<PasskeyInterface>
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
class PasskeyRepository extends EntityRepository
{
  /**
   * retrieveByCredentialHash
   *
   * @param string $credentialHash
   *
   * @return PasskeyInterface|null With its user
   */
  public function retrieveByCredentialHash(string $credentialHash): ?PasskeyInterface
  {
    $passkey = $this->createQueryBuilder('root')
      ->innerJoin('root.user', 'user')
      ->addSelect('user')
      ->where('root.credentialHash = :credentialHash')
      ->setParameter('credentialHash', $credentialHash)
      ->getQuery()
      ->getOneOrNullResult();

    return $passkey instanceof PasskeyInterface ? $passkey : null;
  }

  /**
   * selectByUser
   *
   * @param string $userId
   *
   * @return list<PasskeyInterface> The oldest first
   */
  public function selectByUser(string $userId): array
  {
    /** @var list<PasskeyInterface> $passkeys */
    $passkeys = $this->createQueryBuilder('root')
      ->where('IDENTITY(root.user) = :userId')
      ->setParameter('userId', $userId)
      ->orderBy('root.createdAt', 'ASC')
      ->addOrderBy('root.id', 'ASC')
      ->getQuery()
      ->getResult();

    return $passkeys;
  }

  /**
   * retrieveByUser
   *
   * @param string $userId
   * @param string $id
   *
   * @return PasskeyInterface|null Null too when it is the passkey of another user
   */
  public function retrieveByUser(string $userId, string $id): ?PasskeyInterface
  {
    $passkey = $this->createQueryBuilder('root')
      ->where('root.id = :id')
      ->andWhere('IDENTITY(root.user) = :userId')
      ->setParameter('id', $id)
      ->setParameter('userId', $userId)
      ->getQuery()
      ->getOneOrNullResult();

    return $passkey instanceof PasskeyInterface ? $passkey : null;
  }

  /**
   * hasCredential
   *
   * @param string $id
   * @param string $credential Credential record, in JSON
   *
   * @return bool True when the passkey exists with this credential
   */
  public function hasCredential(string $id, string $credential): bool
  {
    return [] !== $this->createQueryBuilder('root')
      ->select('root.id')
      ->where('root.id = :id')
      ->andWhere('root.credential = :credential')
      ->setParameter('id', $id)
      ->setParameter('credential', $credential, Types::TEXT)
      ->getQuery()
      ->getSingleColumnResult();
  }

  /**
   * hasPasskey
   *
   * @param string $userId
   *
   * @return bool
   */
  public function hasPasskey(string $userId): bool
  {
    return [] !== $this->createQueryBuilder('root')
      ->select('root.id')
      ->where('IDENTITY(root.user) = :userId')
      ->setParameter('userId', $userId)
      ->setMaxResults(1)
      ->getQuery()
      ->getSingleColumnResult();
  }
}
