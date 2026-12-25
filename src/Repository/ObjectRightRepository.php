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
use Austral\SecurityBundle\Entity\Interfaces\ObjectRightInterface;

/**
 * Austral Object Right Repository.
 *
 * @extends EntityRepository<ObjectRightInterface>
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
class ObjectRightRepository extends EntityRepository
{
  /**
   * retrieveByObject
   *
   * @param string $objectClass Root class of the entity
   * @param string $objectId
   *
   * @return ObjectRightInterface|null
   */
  public function retrieveByObject(string $objectClass, string $objectId): ?ObjectRightInterface
  {
    return $this->selectByObjects($objectClass, [$objectId])[0] ?? null;
  }

  /**
   * selectByObjects
   *
   * @param string       $objectClass Root class of the entities
   * @param list<string> $objectIds
   *
   * @return list<ObjectRightInterface>
   */
  public function selectByObjects(string $objectClass, array $objectIds): array
  {
    if ([] === $objectIds)
    {
      return [];
    }
    /** @var list<ObjectRightInterface> $rights */
    $rights = $this->createQueryBuilder('root')
      ->where('root.objectClass = :objectClass')
      ->andWhere('root.objectId IN (:objectIds)')
      ->setParameter('objectClass', $objectClass)
      ->setParameter('objectIds', $objectIds)
      ->getQuery()
      ->getResult();

    return $rights;
  }

  /**
   * selectGrantedIds
   * The objects, among the ids given, whose owner is the user or that list one of the groups.
   *
   * @param string       $objectClass Root class of the entities
   * @param list<string> $objectIds
   * @param string       $userId
   * @param list<string> $groupIds
   *
   * @return list<string>
   */
  public function selectGrantedIds(string $objectClass, array $objectIds, string $userId, array $groupIds): array
  {
    if ([] === $objectIds)
    {
      return [];
    }
    $queryBuilder = $this->createQueryBuilder('root')
      ->select('DISTINCT root.objectId')
      ->where('root.objectClass = :objectClass')
      ->andWhere('root.objectId IN (:objectIds)')
      ->setParameter('objectClass', $objectClass)
      ->setParameter('objectIds', $objectIds)
      ->setParameter('userId', $userId);
    if ([] === $groupIds)
    {
      $queryBuilder->andWhere('IDENTITY(root.owner) = :userId');
    }
    else
    {
      $queryBuilder->leftJoin('root.groups', 'groups')
        ->andWhere('IDENTITY(root.owner) = :userId OR groups.id IN (:groupIds)')
        ->setParameter('groupIds', $groupIds);
    }

    return array_values(array_map('strval', $queryBuilder->getQuery()->getSingleColumnResult()));
  }
}
