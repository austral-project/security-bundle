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

namespace Austral\SecurityBundle\Bridge\Admin;

use Austral\AdminBundle\Admin\Admin;
use Austral\AdminBundle\Event\AdminEvents;
use Austral\AdminBundle\Event\FilterAdminEvent;
use Austral\AdminBundle\Event\FormAdminEvent;
use Austral\AdminBundle\Event\ListAdminEvent;
use Austral\AdminBundle\Event\ObjectAdminEvent;
use Austral\AdminBundle\Event\QueryAdminEvent;
use Austral\AdminBundle\Security\RoleTree;
use Austral\FilterBundle\Filter\SearchFilter;
use Austral\FormBundle\Field\EntityField;
use Austral\FormBundle\Field\SwitchField;
use Austral\FormBundle\Field\TextField;
use Austral\ListBundle\Column\ValueColumn;
use Austral\SecurityBundle\Entity\Interfaces\GroupInterface;
use Austral\SecurityBundle\Entity\Interfaces\RoleInterface;
use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\EntityManager\RoleEntityManager;
use Doctrine\Common\Collections\Collection;
use Doctrine\ORM\EntityRepository;
use Doctrine\ORM\PersistentCollection;
use Doctrine\ORM\QueryBuilder;
use Symfony\Component\Security\Core\Authorization\AuthorizationCheckerInterface;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;
use Symfony\Component\String\Slugger\AsciiSlugger;
use Symfony\Component\Validator\Constraints\NotBlank;
use Symfony\Contracts\Translation\TranslatorInterface;

/**
 * Austral Group Admin.
 *
 * Module security/groups: a group gives roles to its users. The roles of the modules are switches, by module, in
 * the order of the navigation; a role missing in the database is created when it is given. A user gives only the
 * roles he has (a root user has them all). A group that has a role he does not have is protected: he does not change its
 * roles, and does not delete nor duplicate it (its users have more rights than him).
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
class GroupAdmin extends Admin
{
  use RowActionsTrait;

  /**
   * @var array<string, RoleInterface>|null
   */
  private ?array $roles = null;

  /**
   * @param RoleTree                      $roleTree
   * @param RoleEntityManager             $roleEntityManager
   * @param AuthorizationCheckerInterface $authorizationChecker
   * @param TranslatorInterface           $translator
   * @param class-string<GroupInterface>  $groupClass
   */
  public function __construct(
    private readonly RoleTree $roleTree,
    private readonly RoleEntityManager $roleEntityManager,
    private readonly AuthorizationCheckerInterface $authorizationChecker,
    private readonly TranslatorInterface $translator,
    private readonly string $groupClass,
  ) {
  }

  /**
   * @return array<string, string>
   */
  public function getEvents(): array
  {
    return [
      AdminEvents::FORM_SAVE_BEFORE => 'formSaveBefore',
      AdminEvents::DELETE_BEFORE => 'deleteBefore',
      AdminEvents::DUPLICATE => 'duplicateBefore',
    ];
  }

  /**
   * @param QueryAdminEvent $event
   *
   * @return void
   */
  public function configureQuery(QueryAdminEvent $event): void
  {
    if ($event->is(QueryAdminEvent::CONTEXT_LIST) || $event->is(QueryAdminEvent::CONTEXT_EXPORT))
    {
      $event->getQueryBuilder()->orderBy($event->getRootAlias().'.name', 'ASC');
    }
  }

  /**
   * @param ListAdminEvent $event
   *
   * @return void
   */
  public function configureListMapper(ListAdminEvent $event): void
  {
    $event->getMapper()
      ->add(new ValueColumn('name'))
      ->add(new ValueColumn('keyname'))
      ->add(new ValueColumn('roles', ['getter' => static fn (GroupInterface $group): string => (string) \count($group->getRolesArray())]));
    $this->restrictRowActions($event->getMapper(), fn (object|array|null $group = null): bool => $group instanceof GroupInterface && $this->canChangeRoles($group->getRolesArray()));
  }

  /**
   * @param FilterAdminEvent $event
   *
   * @return void
   */
  public function configureFilterMapper(FilterAdminEvent $event): void
  {
    $event->getMapper()->filter()->add(new SearchFilter('search', ['properties' => ['name', 'keyname']]));
  }

  /**
   * @param FormAdminEvent $event
   *
   * @return void
   */
  public function configureFormMapper(FormAdminEvent $event): void
  {
    $mapper = $event->getMapper();
    $mapper->addFieldset('generalInformation', 'fieldset.generalInformation')
      ->add(TextField::create('name', ['required' => true, 'constraints' => [new NotBlank()], 'form_options' => ['empty_data' => '']]))
      ->add(TextField::create('keyname', ['auto_constraints' => false, 'helper' => 'helpers.keyname', 'form_options' => ['empty_data' => '']]))
      ->add(SwitchField::create('isShareable', ['helper' => 'helpers.isShareable']));

    $group = $event->getObject();
    if (!$event->isCreate() && $group instanceof GroupInterface && !$this->canChangeRoles($group->getRolesArray()))
    {
      return;
    }
    $fieldset = $mapper->addFieldset('roles', 'fieldset.permissions');
    $fieldset->add(EntityField::create('parents', $this->groupClass, [
      'helper' => 'helpers.groupParents',
      'allow' => ['create' => false, 'edit' => false],
      'form_options' => [
        'multiple' => true,
        'expanded' => false,
        'by_reference' => false,
        // The roles and the parents of every group are read by the filter below
        'query_builder' => static fn (EntityRepository $repository): QueryBuilder => $repository->createQueryBuilder('g')
          ->leftJoin('g.roles', 'roles')->addSelect('roles')
          ->leftJoin('g.parents', 'parents')->addSelect('parents')
          ->orderBy('g.name', 'ASC'),
        'choice_filter' => fn (?GroupInterface $parent): bool => null === $parent || ($group instanceof GroupInterface && $this->canInherit($group, $parent)),
      ],
    ]));
    $inherited = $group instanceof GroupInterface ? $this->inheritedRoles($group) : [];
    foreach ($this->roleTree->modules() as $module)
    {
      $definition = $module['definition'];
      $roles = array_filter($module['roles'], fn (string $action, string $role): bool => $this->authorizationChecker->isGranted($role), \ARRAY_FILTER_USE_BOTH);
      if (!$roles)
      {
        continue;
      }
      $fields = $fieldset->addGroup(str_replace('/', '-', $definition->getPath()), "pages.names.{$definition->getTranslationKey()}.plural");
      foreach ($roles as $role => $action)
      {
        $name = $this->roleTree->name($definition, $action);
        $parents = $inherited[$role] ?? [];
        $fields->add(SwitchField::create($role, [
          'label' => "roles.{$action}",
          'mapped' => true,
          // An inherited role is on and cannot be removed here: a disabled field is never written
          'helper' => $parents ? $this->translator->trans('helpers.inheritedRole', ['%groups%' => implode(', ', $parents)], 'austral') : null,
          'form_options' => ['disabled' => [] !== $parents],
          'getter' => fn (GroupInterface $group): bool => [] !== $parents || $this->hasRole($group, $role),
          'setter' => function (GroupInterface &$group, mixed $value) use ($role, $name): void {
            $this->setRole($group, $role, $name, (bool) $value);
          },
        ]));
      }
    }
  }

  /**
   * @param FormAdminEvent $event
   *
   * @return void
   *
   * @throws AccessDeniedException when the roles or the parents of a group that has a role the user does not have change, or
   *                               when a parent added has such a role
   */
  protected function formSaveBefore(FormAdminEvent $event): void
  {
    $group = $event->getObject();
    if (!$group instanceof GroupInterface)
    {
      return;
    }
    if ('' === trim($group->getKeyname()))
    {
      $group->setKeyname(new AsciiSlugger()->slug($group->getName(), '_')->lower()->toString());
    }
    // The switches left out by configureFormMapper(), checked again: the application can add them back
    $originalRoles = $this->originals($group->getRoles());
    $originalParents = $this->originals($group->getParents());
    if (!$event->isCreate() && ($this->isChanged($group->getRoles(), $originalRoles) || $this->isChanged($group->getParents(), $originalParents)))
    {
      $names = array_map(static fn (RoleInterface $role): string => $role->getRole(), $originalRoles);
      foreach ($originalParents as $parent)
      {
        array_push($names, ...$parent->getRolesArray());
      }
      if (!$this->canChangeRoles($names))
      {
        throw new AccessDeniedException('You cannot change the roles of a group that has roles you do not have.');
      }
    }
    foreach ($group->getParents() as $parent)
    {
      if (!\in_array($parent, $originalParents, true) && !$this->hasRoles($parent))
      {
        throw new AccessDeniedException(\sprintf('The group "%s" has roles you do not have.', $parent->getKeyname()));
      }
    }
  }

  /**
   * deleteBefore
   *
   * @param ObjectAdminEvent $event
   *
   * @return void
   *
   * @throws AccessDeniedException when the group has a role the user does not have
   */
  protected function deleteBefore(ObjectAdminEvent $event): void
  {
    $group = $event->getObject();
    if ($group instanceof GroupInterface && !$this->canChangeRoles($group->getRolesArray()))
    {
      throw new AccessDeniedException('You cannot delete a group that has roles you do not have.');
    }
  }

  /**
   * duplicateBefore
   *
   * @param ObjectAdminEvent $event
   *
   * @return void
   *
   * @throws AccessDeniedException when the group copied has a role the user does not have
   */
  protected function duplicateBefore(ObjectAdminEvent $event): void
  {
    $source = $event->getSource();
    if ($source instanceof GroupInterface && !$this->canChangeRoles($source->getRolesArray()))
    {
      throw new AccessDeniedException('You cannot duplicate a group that has roles you do not have.');
    }
  }

  /**
   * canChangeRoles
   * The rule of AbstractUserAdmin::canChangeLogin(), ROLE_USER_ACCESS left out too.
   *
   * @param list<string> $roles Names of the roles of a group, with those of its parents
   *
   * @return bool
   */
  private function canChangeRoles(array $roles): bool
  {
    return array_all($roles, fn (string $role): bool => UserInterface::ROLE_USER_ACCESS === $role || $this->authorizationChecker->isGranted($role));
  }

  /**
   * canInherit
   * Neither the group itself nor one that inherits from it, and a user attaches only a group whose roles he has. A parent
   * the group already has stays in the list: the form must not lose it.
   *
   * @param GroupInterface $group
   * @param GroupInterface $parent
   *
   * @return bool
   */
  private function canInherit(GroupInterface $group, GroupInterface $parent): bool
  {
    return $group->getParents()->contains($parent)
      || ($group !== $parent && !\in_array($group, $parent->getAllParents(), true) && $this->hasRoles($parent));
  }

  /**
   * hasRoles
   * A parent gives its roles: the rule of AbstractUserAdmin::canGiveGroup(), without exception for ROLE_USER_ACCESS.
   *
   * @param GroupInterface $parent
   *
   * @return bool True when the user has all the roles of the group and of its parents
   */
  private function hasRoles(GroupInterface $parent): bool
  {
    return array_all($parent->getRolesArray(), fn (string $role): bool => $this->authorizationChecker->isGranted($role));
  }

  /**
   * inheritedRoles
   *
   * @param GroupInterface $group
   *
   * @return array<string, list<string>> Role => names of the groups that give it
   */
  private function inheritedRoles(GroupInterface $group): array
  {
    $inherited = [];
    foreach ($group->getAllParents() as $parent)
    {
      foreach ($parent->getRoles() as $role)
      {
        $inherited[$role->getRole()][] = $parent->getName();
      }
    }

    return $inherited;
  }

  /**
   * hasRole
   *
   * @param GroupInterface $group
   * @param string         $role
   *
   * @return bool True when the group itself has the role, whatever its parents
   */
  private function hasRole(GroupInterface $group, string $role): bool
  {
    return $group->getRoles()->exists(static fn (int $key, RoleInterface $entity): bool => $role === $entity->getRole());
  }

  /**
   * originals
   *
   * @template T of object
   *
   * @param Collection<int, T> $collection
   *
   * @return list<T> The entities of the collection in the database
   */
  private function originals(Collection $collection): array
  {
    // Before the snapshot: a collection not read yet has an empty one
    $collection->toArray();

    return $collection instanceof PersistentCollection ? array_values($collection->getSnapshot()) : [];
  }

  /**
   * isChanged
   *
   * @template T of object
   *
   * @param Collection<int, T> $collection
   * @param list<T>            $originals
   *
   * @return bool
   */
  private function isChanged(Collection $collection, array $originals): bool
  {
    return \count($collection) !== \count($originals) || !$collection->forAll(static fn (int $key, object $entity): bool => \in_array($entity, $originals, true));
  }

  /**
   * @param GroupInterface $group
   * @param string         $role
   * @param string         $name    Name of a role created
   * @param bool           $enabled
   *
   * @return void
   */
  private function setRole(GroupInterface $group, string $role, string $name, bool $enabled): void
  {
    if (!$this->authorizationChecker->isGranted($role))
    {
      return;
    }
    $this->roles ??= $this->roleEntityManager->selectRoles();
    $entity = $this->roles[$role] ?? null;
    if (!$enabled)
    {
      if (null !== $entity)
      {
        $group->removeRole($entity);
      }

      return;
    }
    if (null === $entity)
    {
      $entity = $this->roleEntityManager->create();
      $entity->setRole($role)->setName($name);
      $this->roleEntityManager->update($entity, false);
      $this->roles[$role] = $entity;
    }
    if (!$this->hasRole($group, $role))
    {
      $group->addRole($entity);
    }
  }
}
