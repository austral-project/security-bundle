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

use Austral\AdminBundle\Event\FormAdminEvent;
use Austral\AdminBundle\Event\ObjectAdminEvent;
use Austral\AdminBundle\Event\QueryAdminEvent;
use Austral\AdminBundle\Module\Module;
use Austral\AdminBundle\Module\ModuleAction;
use Austral\EntityBundle\Event\EntityManagerEvent;
use Austral\FormBundle\Field\EntityField;
use Austral\FormBundle\Layout\Fieldset;
use Austral\SecurityBundle\Entity\Interfaces\GroupInterface;
use Austral\SecurityBundle\Entity\Interfaces\ObjectRightInterface;
use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\EntityManager\ObjectRightEntityManager;
use Doctrine\ORM\EntityRepository;
use Doctrine\ORM\QueryBuilder;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Contracts\Service\ResetInterface;

/**
 * Austral Object Right Listener.
 *
 * The rights of the objects of the admin modules with the object rights enabled:
 * - an object created or duplicated belongs to its author (the groups of the source are not copied);
 * - the fieldset of the owner and of the groups in the form, for the users with the role _ALL_OBJECTS only: it is not
 *   built for the others, a value they would send is never read.
 * The right is persisted before the save of the object: both are written by the same flush. The id of an object made by
 * the database is known after this flush only: its right is saved just after, by a second one.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class ObjectRightListener implements ResetInterface
{
  public const string FIELDSET = 'objectRight';
  public const string FIELD_OWNER = 'objectRightOwner';
  public const string FIELD_GROUPS = 'objectRightGroups';

  /**
   * Rights of the forms built with the fieldset, by object.
   *
   * @var \WeakMap<object, ObjectRightInterface>
   */
  private \WeakMap $edited;

  /**
   * Rights of the new objects whose id is not known yet, by object.
   *
   * @var \WeakMap<object, ObjectRightInterface>
   */
  private \WeakMap $pending;

  /**
   * ObjectRightListener constructor
   *
   * @param ObjectRightEntityManager     $rights
   * @param OwnerObjectRight             $ownerObjectRight
   * @param TokenStorageInterface        $tokenStorage
   * @param class-string<UserInterface>  $userClass
   * @param class-string<GroupInterface> $groupClass
   */
  public function __construct(
    private readonly ObjectRightEntityManager $rights,
    private readonly OwnerObjectRight $ownerObjectRight,
    private readonly TokenStorageInterface $tokenStorage,
    private readonly string $userClass,
    private readonly string $groupClass,
  ) {
    $this->reset();
  }

  /**
   * {@inheritDoc}
   */
  public function reset(): void
  {
    $this->edited = new \WeakMap();
    $this->pending = new \WeakMap();
  }

  /**
   * checkEntity
   * Listener of AdminEvents::QUERY: an entity whose id cannot be held by a right is an error at the first query of its
   * module, for every user (the rule alone would be asked only for the restricted ones).
   *
   * @param QueryAdminEvent $event
   *
   * @return void
   */
  public function checkEntity(QueryAdminEvent $event): void
  {
    $definition = $event->getModule()->getDefinition();
    $class = $definition->getEntityClass();
    if (null !== $class && $definition->isObjectRightsEnabled())
    {
      $this->rights->objectClass($class);
    }
  }

  /**
   * configureForm
   * Listener of AdminEvents::FORM_CONFIGURE: the fieldset of the right.
   *
   * @param FormAdminEvent $event
   *
   * @return void
   */
  public function configureForm(FormAdminEvent $event): void
  {
    $module = $event->getModule();
    $object = $event->getObject();
    if (!$module->getDefinition()->isObjectRightsEnabled() || !$module->isGranted(ModuleAction::ALL_OBJECTS))
    {
      return;
    }
    $right = $event->isCreate() ? null : $this->rights->retrieveByObject($object);
    $right ??= $this->newRight($module, $event->isCreate() ? $this->currentUser() : null);
    $this->edited[$object] = $right;

    $event->getMapper()->addFieldset(self::FIELDSET, 'fieldset.objectRight', Fieldset::POSITION_RIGHT)
      ->add(EntityField::create(self::FIELD_OWNER, $this->userClass, [
        'helper' => 'helpers.objectRightOwner',
        'allow' => ['create' => false, 'edit' => false],
        'query_builder' => fn (EntityRepository $repository): QueryBuilder => $this->owners($repository, $right->getOwner()),
        'getter' => static fn (): ?UserInterface => $right->getOwner(),
        'setter' => static function (object &$object, ?UserInterface $owner) use ($right): void {
          $right->setOwner($owner);
        },
      ]))
      ->add(EntityField::create(self::FIELD_GROUPS, $this->groupClass, [
        'helper' => 'helpers.objectRightGroups',
        'allow' => ['create' => false, 'edit' => false],
        'query_builder' => static fn (EntityRepository $repository): QueryBuilder => $repository->createQueryBuilder('root')->orderBy('root.name', 'ASC'),
        'getter' => static fn (): array => array_values($right->getGroups()->toArray()),
        'setter' => static function (object &$object, iterable $groups) use ($right): void {
          $right->setGroups($groups);
        },
        'form_options' => ['multiple' => true, 'expanded' => false],
      ]));
  }

  /**
   * saveBefore
   * Listener of AdminEvents::FORM_SAVE_BEFORE: the right of a new object (its author without the fieldset), or the one
   * changed in the fieldset.
   *
   * @param FormAdminEvent $event
   *
   * @return void
   */
  public function saveBefore(FormAdminEvent $event): void
  {
    $module = $event->getModule();
    if (!$module->getDefinition()->isObjectRightsEnabled())
    {
      return;
    }
    $object = $event->getObject();
    $right = $this->edited[$object] ?? null;
    if ($event->isCreate())
    {
      $this->assign($object, $right ?? $this->newRight($module, $this->currentUser()));
    }
    elseif (null !== $right && ('' !== $right->getObjectId() || null !== $right->getOwner() || !$right->getGroups()->isEmpty()))
    {
      $this->assign($object, $right);
    }
  }

  /**
   * duplicate
   * Listener of AdminEvents::DUPLICATE, dispatched before the save of the copy: the copy belongs to its author.
   *
   * @param ObjectAdminEvent $event
   *
   * @return void
   */
  public function duplicate(ObjectAdminEvent $event): void
  {
    $module = $event->getModule();
    if ($module->getDefinition()->isObjectRightsEnabled())
    {
      $this->assign($event->getObject(), $this->newRight($module, $this->currentUser()));
    }
  }

  /**
   * pushAfter
   * Listener of EntityManagerEvent::EVENT_PUSH_AFTER, dispatched for the objects created and duplicated: the right of
   * an object whose id has just been made by the database. The right of a former object of the same id is replaced.
   *
   * @param EntityManagerEvent<object> $event
   *
   * @return void
   */
  public function pushAfter(EntityManagerEvent $event): void
  {
    $object = $event->getObject();
    $right = $this->pending[$object] ?? null;
    if (null === $right || null === $this->rights->objectId($object))
    {
      return;
    }
    unset($this->pending[$object]);
    $former = $this->rights->retrieveByObject($object);
    if (null !== $former)
    {
      $right = $former->setModule($right->getModule())->setOwner($right->getOwner())->setGroups($right->getGroups());
    }
    $this->assign($object, $right);
    $this->rights->flush();
  }

  /**
   * assign
   * Gives its right to an object: persisted, written by the flush of the object. Without id yet, kept until pushAfter().
   *
   * @param object               $object
   * @param ObjectRightInterface $right
   *
   * @return void
   */
  private function assign(object $object, ObjectRightInterface $right): void
  {
    $this->ownerObjectRight->reset();
    $objectId = $this->rights->objectId($object);
    if (null === $objectId)
    {
      $this->pending[$object] = $right;

      return;
    }
    $right->setObjectClass($this->rights->objectClass($object))->setObjectId($objectId);
    $this->rights->update($right, false);
  }

  /**
   * newRight
   *
   * @param Module             $module
   * @param UserInterface|null $owner
   *
   * @return ObjectRightInterface Not persisted
   */
  private function newRight(Module $module, ?UserInterface $owner): ObjectRightInterface
  {
    return $this->rights->create()->setModule($module->getDefinition()->getSecurityKey())->setOwner($owner);
  }

  /**
   * owners
   * The owners offered: the active administrators, without the root users for a user who is not root (as in the module
   * of the administrators). The current owner always stays in the list: the form must not lose it.
   *
   * @param EntityRepository<object> $repository
   * @param UserInterface|null       $owner
   *
   * @return QueryBuilder
   */
  private function owners(EntityRepository $repository, ?UserInterface $owner): QueryBuilder
  {
    $types = [UserInterface::USER_TYPE_ADMIN];
    if (true === $this->currentUser()?->isSuperAdmin())
    {
      $types[] = UserInterface::USER_TYPE_ROOT;
    }
    $queryBuilder = $repository->createQueryBuilder('root')
      ->where('root.typeUser IN (:types) AND root.isActive = :active')
      ->setParameter('types', $types)
      ->setParameter('active', true)
      ->orderBy('root.lastname', 'ASC')
      ->addOrderBy('root.firstname', 'ASC')
      ->addOrderBy('root.email', 'ASC');
    if (null !== $owner)
    {
      $queryBuilder->orWhere('root.id = :owner')->setParameter('owner', $owner->getId());
    }

    return $queryBuilder;
  }

  /**
   * currentUser
   * The user of the session or of the token of the request (mcp-bundle), as an entity managed by Doctrine.
   *
   * @return UserInterface|null
   */
  private function currentUser(): ?UserInterface
  {
    $user = $this->tokenStorage->getToken()?->getUser();
    if (!$user instanceof UserInterface)
    {
      return null;
    }
    $user = $this->rights->getDoctrineEntityManager()->find($this->userClass, $user->getId());

    return $user instanceof UserInterface ? $user : null;
  }
}
