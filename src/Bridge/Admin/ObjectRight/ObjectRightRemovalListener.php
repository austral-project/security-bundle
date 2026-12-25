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

namespace Austral\SecurityBundle\Bridge\Admin\ObjectRight;

use Austral\AdminBundle\Module\ModuleRegistry;
use Austral\SecurityBundle\EntityManager\ObjectRightEntityManager;
use Doctrine\ORM\Event\OnFlushEventArgs;

/**
 * Austral Object Right Removal Listener.
 *
 * Doctrine listener (onFlush): the right of an object really deleted is deleted with it, in the same transaction,
 * wherever the deletion comes from (admin, command, purge of a trash). An object moved to a trash is not removed: it
 * keeps its right. Only the classes of the admin modules with the object rights enabled are looked at: no query for
 * the others.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class ObjectRightRemovalListener
{
  /**
   * Rights read by query.
   */
  private const int BATCH = 500;

  /**
   * ObjectRightRemovalListener constructor
   *
   * @param \Closure(): ObjectRightEntityManager $rights  Called only for an object that has a right
   * @param ModuleRegistry                       $modules
   */
  public function __construct(
    private readonly \Closure $rights,
    private readonly ModuleRegistry $modules,
  ) {
  }

  /**
   * onFlush
   *
   * @param OnFlushEventArgs $event
   *
   * @return void
   */
  public function onFlush(OnFlushEventArgs $event): void
  {
    $entityManager = $event->getObjectManager();
    $objects = array_filter($entityManager->getUnitOfWork()->getScheduledEntityDeletions(), $this->hasRight(...));
    if ([] === $objects)
    {
      return;
    }
    $rights = ($this->rights)();
    $ids = [];
    foreach ($objects as $object)
    {
      $objectId = $rights->objectId($object);
      if (null !== $objectId)
      {
        $ids[$rights->objectClass($object)][] = $objectId;
      }
    }
    foreach ($ids as $class => $objectIds)
    {
      foreach (array_chunk($objectIds, self::BATCH) as $chunk)
      {
        foreach ($rights->selectByObjects($class, $chunk) as $right)
        {
          $entityManager->remove($right);
        }
      }
    }
  }

  /**
   * hasRight
   * The object is one of an admin module with the object rights enabled.
   *
   * @param object $object
   *
   * @return bool
   */
  private function hasRight(object $object): bool
  {
    foreach ($this->modules->findByEntity($object) as $definition)
    {
      if ($definition->isObjectRightsEnabled())
      {
        return true;
      }
    }

    return false;
  }
}
