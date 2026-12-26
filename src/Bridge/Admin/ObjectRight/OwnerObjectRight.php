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

use Austral\AdminBundle\Module\Module;
use Austral\AdminBundle\Module\ModuleAction;
use Austral\AdminBundle\Security\ObjectRightRuleInterface;
use Austral\SecurityBundle\Entity\Interfaces\GroupInterface;
use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\EntityManager\ObjectRightEntityManager;
use Doctrine\ORM\QueryBuilder;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Contracts\Service\ResetInterface;

/**
 * Austral Owner Object Right.
 *
 * Rule of the object rights of admin-bundle: a user works on the objects he owns and on the ones given to one of his
 * groups (entity ObjectRight). An object without right is for the users with the role _ALL_OBJECTS only, as is every
 * object for a user who is not a user of security-bundle. admin-bundle asks the rule only for the users without this
 * role, in the modules with the object rights enabled.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class OwnerObjectRight implements ObjectRightRuleInterface, ResetInterface
{
  /**
   * Beginning of the names of the aliases and of the parameters added to a query.
   */
  public const string PREFIX = 'austral_object_right';

  /**
   * Objects read by query of isGranted().
   */
  private const int BATCH = 500;

  /**
   * Answers already read, by user, class and id of the object.
   *
   * @var array<string, array<string, array<array-key, bool>>>
   */
  private array $granted = [];

  /**
   * OwnerObjectRight constructor
   *
   * @param ObjectRightEntityManager $rights
   * @param TokenStorageInterface    $tokenStorage
   */
  public function __construct(
    private readonly ObjectRightEntityManager $rights,
    private readonly TokenStorageInterface $tokenStorage,
  ) {
  }

  /**
   * {@inheritDoc}
   */
  public function restrict(Module $module, QueryBuilder $queryBuilder, string $rootAlias, string $context): void
  {
    $user = $this->currentUser();
    $metadata = $module->getEntityManager()->getClassMetadata();
    if (null === $user || null === $metadata)
    {
      $queryBuilder->andWhere('1 = 0');

      return;
    }
    // The names are used once in the query, even when it is restricted twice
    $index = 0;
    do
    {
      $prefix = self::PREFIX.'_'.$index++;
    }
    while (null !== $queryBuilder->getParameter("{$prefix}_class"));

    $identifier = "{$rootAlias}.{$metadata->getSingleIdentifierFieldName()}";
    // An id that is not a string is compared as a string (PostgreSQL has no comparison of an integer with a string)
    $objectId = \in_array($metadata->getTypeOfField($metadata->getSingleIdentifierFieldName()), ['string', 'ascii_string'], true) ? $identifier : "CONCAT({$identifier}, '')";
    $granted = ["IDENTITY({$prefix}.owner) = :{$prefix}_user"];
    foreach ($this->groupIds($user) as $position => $groupId)
    {
      // No join on the groups: Doctrine refuses it in a query read with toIterable() (export)
      $granted[] = ":{$prefix}_group_{$position} MEMBER OF {$prefix}.groups";
      $queryBuilder->setParameter("{$prefix}_group_{$position}", $groupId);
    }
    $granted = implode(' OR ', $granted);
    $queryBuilder
      ->andWhere($queryBuilder->expr()->exists("SELECT {$prefix}.id FROM {$this->rights->getClass()} {$prefix} WHERE {$prefix}.objectClass = :{$prefix}_class AND {$prefix}.objectId = {$objectId} AND ({$granted})"))
      ->setParameter("{$prefix}_class", $this->rights->objectClass($metadata->getName()))
      ->setParameter("{$prefix}_user", $user->getId());
  }

  /**
   * {@inheritDoc}
   */
  public function isGranted(Module $module, string $action, object $object): bool
  {
    if (ModuleAction::CREATE === $action)
    {
      // The object does not exist yet: its owner will be the user
      return true;
    }
    $user = $this->currentUser();
    $objectId = $this->rights->objectId($object);
    if (null === $user || null === $objectId)
    {
      return false;
    }
    $class = $this->rights->objectClass($object);

    return $this->granted[$user->getId()][$class][$objectId] ?? $this->read($user, $class, $objectId);
  }

  /**
   * {@inheritDoc}
   */
  public function reset(): void
  {
    $this->granted = [];
  }

  /**
   * read
   * Reads the right of an object, with the ones of the objects of the same class already loaded: the buttons of every
   * row of a list ask it, one query answers for the page.
   *
   * @param UserInterface $user
   * @param string        $class
   * @param string        $objectId
   *
   * @return bool
   */
  private function read(UserInterface $user, string $class, string $objectId): bool
  {
    $known = $this->granted[$user->getId()][$class] ?? [];
    $ids = [$objectId => $objectId];
    foreach ($this->rights->getDoctrineEntityManager()->getUnitOfWork()->getIdentityMap()[$class] ?? [] as $loaded)
    {
      if (\count($ids) >= self::BATCH)
      {
        break;
      }
      $id = $this->rights->objectId($loaded);
      if (null !== $id && !isset($known[$id]))
      {
        $ids[$id] = $id;
      }
    }
    $granted = array_fill_keys($this->rights->selectGrantedIds($class, array_values($ids), $user->getId(), $this->groupIds($user)), true);
    foreach ($ids as $id)
    {
      $this->granted[$user->getId()][$class][$id] = isset($granted[$id]);
    }

    return isset($granted[$objectId]);
  }

  /**
   * groupIds
   *
   * @param UserInterface $user
   *
   * @return list<string>
   */
  private function groupIds(UserInterface $user): array
  {
    return array_map(static fn (GroupInterface $group): string => $group->getId(), $this->groups($user));
  }

  /**
   * groups
   * The groups that open the objects to a user: his groups and those they inherit from. An object shared with "Editors" is
   * open to the users of "Editors Nantes", its child; not the other way round.
   *
   * @param UserInterface $user
   *
   * @return list<GroupInterface>
   */
  public function groups(UserInterface $user): array
  {
    $groups = [];
    foreach ($user->getGroups() as $group)
    {
      foreach ([$group, ...$group->getAllParents()] as $granted)
      {
        $groups[$granted->getId()] = $granted;
      }
    }

    return array_values($groups);
  }

  /**
   * currentUser
   *
   * @return UserInterface|null
   */
  private function currentUser(): ?UserInterface
  {
    $user = $this->tokenStorage->getToken()?->getUser();

    return $user instanceof UserInterface ? $user : null;
  }
}
