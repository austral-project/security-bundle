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
use Austral\AdminBundle\Module\Module;
use Austral\AdminBundle\Page\EntityQuery;
use Austral\AdminBundle\Page\FormAction;
use Austral\AdminBundle\Routing\AdminRouteLoader;
use Austral\AdminBundle\Routing\AdminUrlGenerator;
use Austral\FilterBundle\Filter\BooleanFilter;
use Austral\FilterBundle\Filter\SearchFilter;
use Austral\FormBundle\Field\EntityField;
use Austral\FormBundle\Field\PasswordField;
use Austral\FormBundle\Field\SelectField;
use Austral\FormBundle\Field\SwitcherField;
use Austral\FormBundle\Field\TextField;
use Austral\ListBundle\Column\SwitchColumn;
use Austral\ListBundle\Column\ValueColumn;
use Austral\SecurityBundle\Entity\Interfaces\GroupInterface;
use Austral\SecurityBundle\Entity\Interfaces\RoleInterface;
use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\Passkey\PasskeyManager;
use Austral\SecurityBundle\TwoFactor\TwoFactorManager;
use Austral\SecurityBundle\Validator\UniqueLogin;
use Doctrine\Common\Collections\Collection;
use Doctrine\ORM\EntityRepository;
use Doctrine\ORM\PersistentCollection;
use Doctrine\ORM\QueryBuilder;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Authorization\AuthorizationCheckerInterface;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;
use Symfony\Component\Validator\Constraint;
use Symfony\Component\Validator\Constraints\Email;
use Symfony\Component\Validator\Constraints\NotBlank;
use Symfony\Component\Validator\Constraints\Regex;

/**
 * Austral Abstract User Admin.
 *
 * Common part of the users and the administrators. A user who is not root does not see, change or give the type
 * root and gives only the roles and the groups whose roles he has. The account of a user who has a role he does not have is
 * protected: he does not change its login, its password, its status, its type, its roles nor its groups, and does not delete
 * nor duplicate it. Nobody deletes or disables his own account here, nor changes his own login and password ("my account").
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
abstract class AbstractUserAdmin extends Admin
{
  use AvatarFieldsTrait;
  use RowActionsTrait;

  /**
   * @param TokenStorageInterface         $tokenStorage
   * @param AuthorizationCheckerInterface $authorizationChecker
   * @param class-string<GroupInterface>  $groupClass
   * @param class-string<RoleInterface>   $roleClass
   * @param list<string>                  $languages            Languages of the interface
   * @param AdminUrlGenerator|null        $urls
   * @param bool                          $twoFactorEnabled     austral_admin.security.two_factor
   * @param bool                          $passkeyEnabled       austral_admin.security.passkey
   * @param PasskeyManager|null           $passkeys             Null without the entity Passkey
   */
  public function __construct(
    protected readonly TokenStorageInterface $tokenStorage,
    protected readonly AuthorizationCheckerInterface $authorizationChecker,
    protected readonly string $groupClass,
    protected readonly string $roleClass,
    protected readonly array $languages = ['en', 'fr'],
    protected readonly ?AdminUrlGenerator $urls = null,
    protected readonly bool $twoFactorEnabled = false,
    protected readonly bool $passkeyEnabled = false,
    protected readonly ?PasskeyManager $passkeys = null,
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
      AdminEvents::TOGGLE => 'toggleBefore',
    ];
  }

  /**
   * @param QueryBuilder $queryBuilder
   * @param string       $alias
   *
   * @return void
   */
  abstract protected function restrict(QueryBuilder $queryBuilder, string $alias): void;

  /**
   * @return string Type given to a new user
   */
  abstract protected function defaultType(): string;

  /**
   * @param QueryAdminEvent $event
   *
   * @return void
   */
  public function configureQuery(QueryAdminEvent $event): void
  {
    $this->restrict($event->getQueryBuilder(), $event->getRootAlias());
    if ($event->is(QueryAdminEvent::CONTEXT_LIST) || $event->is(QueryAdminEvent::CONTEXT_EXPORT))
    {
      $event->getQueryBuilder()->orderBy($event->getRootAlias().'.username', 'ASC');
    }
  }

  /**
   * @param ListAdminEvent $event
   *
   * @return void
   */
  public function configureListMapper(ListAdminEvent $event): void
  {
    $current = $this->currentUser();
    $toggle = $event->toggle('isActive');
    $event->getMapper()
      ->add(new ValueColumn('username'))
      ->add(new ValueColumn('email'))
      ->add(new ValueColumn('firstname'))
      ->add(new ValueColumn('lastname'))
      ->add(new SwitchColumn('isActive', [
        'label' => 'fields.enabled.entitled',
        'url' => $toggle['url'],
        'granted' => fn (object|array|null $user = null): bool => $user instanceof UserInterface && $user->getId() !== $current?->getId() && $toggle['granted']($user) && $this->canChangeRights($user),
      ]));
    $this->restrictRowActions($event->getMapper(), fn (object|array|null $user = null): bool => $user instanceof UserInterface && $this->canChangeRights($user));
  }

  /**
   * @param FilterAdminEvent $event
   *
   * @return void
   */
  public function configureFilterMapper(FilterAdminEvent $event): void
  {
    $event->getMapper()->filter()
      ->add(new SearchFilter('search', ['properties' => ['username', 'email', 'firstname', 'lastname']]))
      ->add(new BooleanFilter('isActive', ['label' => 'fields.enabled.entitled']));
  }

  /**
   * @param FormAdminEvent $event
   *
   * @return void
   */
  public function configureFormMapper(FormAdminEvent $event): void
  {
    $user = $event->getObject();
    if (!$user instanceof UserInterface)
    {
      return;
    }
    // The type of the module is chosen in the form of a new user
    if ($event->isCreate() && !$this->isTypeAllowed($user->getTypeUser()))
    {
      $user->setTypeUser($this->defaultType());
    }
    $self = $user->getId() === $this->currentUser()?->getId();
    $canChangeRights = $event->isCreate() || $this->canChangeRights($user);
    $languages = [];
    foreach ($this->languages as $language)
    {
      $languages["choices.language.{$language}"] = $language;
    }

    $mapper = $event->getMapper();

    $mapper->addFieldset('rights', false, 'right')
      ->add(SwitcherField::create('isActive', [
        'choices.status.no' => ['value' => false, 'colors' => [
          'backgroundHighlight' => 'var(--color-2-10)',
          'colorChecked' => 'var(--color-2-md)',
          'colorHover' => 'var(--color-2-md)',
        ]],
        'choices.status.yes' => ['value' => true, 'colors' => [
          'backgroundHighlight' => 'var(--others-info-succes-lg)',
          'colorChecked' => 'var(--others-info-succes-sg)',
          'colorHover' => 'var(--others-info-succes-sg)',
        ]],
      ], ['label' => 'fields.enabled.entitled', 'visible' => !$self && $canChangeRights]))
      ->add(SelectField::create('language', $languages));

    $this->addAvatarFields($mapper);

    $mapper->addFieldset('generalInformation', 'fieldset.generalInformation')
      ->addGroup('name')
        ->add(TextField::create('firstname'))
        ->add(TextField::create('lastname'))
      ->end();

    $constraints = [new Regex(pattern: PasswordField::MATCH_DEFAULT, message: 'errors.plainPassword.regex')];
    if ($event->isCreate())
    {
      $constraints[] = new NotBlank(message: 'errors.plainPassword.blank');
    }
    // His own login and password are changed in "my account", which asks for the current password
    if (!$self)
    {
      $canChangeLogin = $event->isCreate() || $this->canChangeLogin($user);
      // A login gives one account only: not the id, the email or the username of another account
      $username = $this->requiredText([new UniqueLogin(userId: $user->getId())]);
      $username['form_options']['disabled'] = !$canChangeLogin;
      $email = $this->requiredText([new Email(mode: Email::VALIDATION_MODE_HTML5), new UniqueLogin(userId: $user->getId())]);
      $email['form_options']['disabled'] = !$canChangeLogin || !$this->canChangeEmail($user);
      $mapper->addFieldset('password', 'fieldset.connexionInformation')
        ->addGroup('login')
          ->add(TextField::create('username', $username))
          ->add(TextField::create('email', $email))
        ->end()
        ->add(PasswordField::create('plainPassword', [
          'auto_constraints' => false,
          'required' => $event->isCreate(),
          'constraints' => $constraints,
          'visible' => $canChangeLogin,
        ]));
    }

    if ($canChangeRights)
    {
      $permissions = $mapper->addFieldset('permissions', 'fieldset.permissions');
      $permissions->add(EntityField::create('securityRoles', $this->roleClass, [
        'form_options' => [
          'multiple' => true,
          'expanded' => false,
          'by_reference' => false,
          'query_builder' => fn (EntityRepository $repository): QueryBuilder => $repository->createQueryBuilder('r')->orderBy('r.name', 'ASC'),
          'choice_filter' => fn (?RoleInterface $role): bool => null === $role || $this->canGiveRole($role),
        ],
      ]));
      $permissions->add(EntityField::create('groups', $this->groupClass, [
        'form_options' => [
          'multiple' => true,
          'expanded' => false,
          'by_reference' => false,
          // The roles and the parents of every group are read by the filter below
          'query_builder' => fn (EntityRepository $repository): QueryBuilder => $repository->createQueryBuilder('g')
            ->leftJoin('g.roles', 'roles')->addSelect('roles')
            ->leftJoin('g.parents', 'parents')->addSelect('parents')
            ->orderBy('g.name', 'ASC'),
          'choice_filter' => fn (?GroupInterface $group): bool => null === $group || $this->canGiveGroup($group),
        ],
      ]));
    }

    $this->configureTypeFields($event);
    $this->configureTwoFactorAction($event, $user);
    $this->configurePasskeyAction($event, $user);
  }

  /**
   * configureTwoFactorAction
   * A root user removes the two-factor authentication of a user who lost his phone and his recovery codes.
   *
   * @param FormAdminEvent $event
   * @param UserInterface  $user
   *
   * @return void
   */
  protected function configureTwoFactorAction(FormAdminEvent $event, UserInterface $user): void
  {
    if (null === $this->urls || !$this->twoFactorEnabled || null === $user->getTwoFactorMethod())
    {
      return;
    }
    $event->getMapper()->addAction(new FormAction('two-factor-reset', [
      'url' => $this->urls->route(AdminRouteLoader::ROUTE_TWO_FACTOR_RESET, ['id' => $user->getId()]),
      'method' => FormAction::METHOD_POST,
      'label' => 'two_factor.reset.action',
      'granted' => $this->isRoot() && $user->getId() !== $this->currentUser()?->getId(),
      'attr' => ['data-confirm' => 'two_factor.reset.confirm', 'data-confirm-text' => 'two_factor.reset.confirm_text', 'data-confirm-color' => 'tertiary'],
    ]));
  }

  /**
   * configurePasskeyAction
   * A root user removes the passkeys of a user who lost his device.
   *
   * @param FormAdminEvent $event
   * @param UserInterface  $user
   *
   * @return void
   */
  protected function configurePasskeyAction(FormAdminEvent $event, UserInterface $user): void
  {
    if (null === $this->urls || !$this->passkeyEnabled || $event->isCreate() || true !== $this->passkeys?->hasPasskey($user))
    {
      return;
    }
    $event->getMapper()->addAction(new FormAction('passkeys-reset', [
      'url' => $this->urls->route(AdminRouteLoader::ROUTE_PASSKEYS_RESET, ['id' => $user->getId()]),
      'method' => FormAction::METHOD_POST,
      'label' => 'passkey.reset.action',
      'granted' => $this->isRoot() && $user->getId() !== $this->currentUser()?->getId(),
      'attr' => ['data-confirm' => 'passkey.reset.confirm', 'data-confirm-text' => 'passkey.reset.confirm_text', 'data-confirm-color' => 'tertiary'],
    ]));
  }

  /**
   * Fields of the type of the user (none for the users).
   *
   * @param FormAdminEvent $event
   *
   * @return void
   */
  protected function configureTypeFields(FormAdminEvent $event): void
  {
  }

  /**
   * @param FormAdminEvent $event
   *
   * @return void
   */
  protected function formSaveBefore(FormAdminEvent $event): void
  {
    $user = $event->getObject();
    if (!$user instanceof UserInterface)
    {
      return;
    }
    if ($event->isCreate() || !$this->isTypeAllowed($user->getTypeUser()))
    {
      $user->setTypeUser($this->isTypeAllowed($user->getTypeUser()) ? $user->getTypeUser() : $this->defaultType());
    }
    $this->checkType($user);
    // The roles and the groups the user cannot give are not in the form: the ones the account had are given back.
    $roles = $user->getSecurityRoles();
    $originals = $roles instanceof PersistentCollection ? array_filter($roles->getSnapshot(), static fn (mixed $role): bool => $role instanceof RoleInterface) : [];
    foreach ($originals as $original)
    {
      if (!$this->canGiveRole($original) && !$roles->contains($original))
      {
        $user->addSecurityRole($original);
      }
    }
    foreach ($roles->toArray() as $role)
    {
      if (!$this->canGiveRole($role) && !\in_array($role, $originals, true))
      {
        throw new AccessDeniedException(\sprintf('You cannot give the role "%s": you do not have it.', $role->getRole()));
      }
    }
    $groups = $user->getGroups();
    $originals = $groups instanceof PersistentCollection ? array_filter($groups->getSnapshot(), static fn (mixed $group): bool => $group instanceof GroupInterface) : [];
    foreach ($originals as $original)
    {
      if (!$this->canGiveGroup($original) && !$groups->contains($original))
      {
        $user->addGroup($original);
      }
    }
    foreach ($groups->toArray() as $group)
    {
      if (!$this->canGiveGroup($group) && !\in_array($group, $originals, true))
      {
        throw new AccessDeniedException(\sprintf('The group "%s" has roles you do not have.', $group->getKeyname()));
      }
    }
    // After the roles and the groups given back: they decide who changes the login
    $this->checkLogin($event, $user);
    if (!$event->isCreate())
    {
      $this->checkRights($event->getModule(), $user);
    }
  }

  /**
   * checkType
   *
   * @param UserInterface $user
   *
   * @return void
   *
   * @throws AccessDeniedException when a user who is not root gives the type root
   */
  protected function checkType(UserInterface $user): void
  {
    if (UserInterface::USER_TYPE_ROOT === $user->getTypeUser() && !$this->isRoot())
    {
      throw new AccessDeniedException('Only a root user gives the type root.');
    }
  }

  /**
   * checkRights
   * The status, the type, the roles and the groups of an existing user, compared with those of the database: whatever the
   * form or the column that changes them.
   *
   * @param Module        $module
   * @param UserInterface $user
   *
   * @return void
   *
   * @throws AccessDeniedException when they change and the user has a role the current user does not have
   */
  protected function checkRights(Module $module, UserInterface $user): void
  {
    $original = $module->getEntityManager()->getDoctrineEntityManager()->getUnitOfWork()->getOriginalEntityData($user);
    $originalType = $original['typeUser'] ?? UserInterface::USER_TYPE_USER;
    $isChanged = ($original['isActive'] ?? null) !== $user->getIsActive()
      || $originalType !== $user->getTypeUser()
      || $this->isCollectionChanged($user->getSecurityRoles())
      || $this->isCollectionChanged($user->getGroups());
    if ($isChanged && ((UserInterface::USER_TYPE_ROOT === $originalType && !$this->isRoot()) || !$this->canChangeRights($user)))
    {
      throw new AccessDeniedException('You cannot change the status, the type, the roles and the groups of a user who has roles you do not have.');
    }
  }

  /**
   * isCollectionChanged
   *
   * @param Collection<int, covariant object> $collection Roles or groups of a user
   *
   * @return bool True when the collection is not the one of the database, in any order
   */
  protected function isCollectionChanged(Collection $collection): bool
  {
    // Before the snapshot: a collection not read yet has an empty one
    $current = $collection->toArray();
    $original = $collection instanceof PersistentCollection ? $collection->getSnapshot() : [];

    return \count($current) !== \count($original) || !array_all($current, static fn (object $object): bool => \in_array($object, $original, true));
  }

  /**
   * checkLogin
   * The fields left out or disabled by configureFormMapper(), checked again before the save: a listener or an Admin class
   * of the application can add them back.
   *
   * @param FormAdminEvent $event
   * @param UserInterface  $user
   *
   * @return void
   *
   * @throws AccessDeniedException when the user changes his own login here, the login of a user who has a role he does not
   *                               have, or the email of a user who receives his two-factor codes by email without being
   *                               root
   */
  protected function checkLogin(FormAdminEvent $event, UserInterface $user): void
  {
    if ($event->isCreate())
    {
      return;
    }
    $original = $event->getModule()->getEntityManager()->getDoctrineEntityManager()->getUnitOfWork()->getOriginalEntityData($user);
    $emailChanged = ($original['email'] ?? null) !== $user->getEmail();
    $loginChanged = $emailChanged || ($original['username'] ?? null) !== $user->getUsername() || !\in_array($user->getPlainPassword(), [null, ''], true);
    if ($loginChanged && $user->getId() === $this->currentUser()?->getId())
    {
      throw new AccessDeniedException('You change your own login and password in "my account".');
    }
    if ($loginChanged && !$this->canChangeLogin($user))
    {
      throw new AccessDeniedException('You cannot change the login and the password of a user who has roles you do not have.');
    }
    if ($emailChanged && !$this->canChangeEmail($user))
    {
      throw new AccessDeniedException('Only a root user changes the email that receives the two-factor codes of a user.');
    }
  }

  /**
   * canChangeLogin
   * The email, the username and the password of a user give his account: they are changed by a user who has all his roles.
   * ROLE_USER_ACCESS, the role of the type user, is left out: an administrator does not have it and manages the users.
   *
   * @param UserInterface $user
   *
   * @return bool
   */
  protected function canChangeLogin(UserInterface $user): bool
  {
    if ($this->isRoot())
    {
      return true;
    }
    foreach ($user->getRoles() as $role)
    {
      if (UserInterface::ROLE_USER_ACCESS !== $role && !$this->authorizationChecker->isGranted($role))
      {
        return false;
      }
    }

    return true;
  }

  /**
   * canChangeRights
   * The status, the type, the roles, the groups and the account itself: the rule of canChangeLogin(), except for his own
   * account, which has its own rules.
   *
   * @param UserInterface $user
   *
   * @return bool
   */
  protected function canChangeRights(UserInterface $user): bool
  {
    return $user->getId() === $this->currentUser()?->getId() || $this->canChangeLogin($user);
  }

  /**
   * canChangeEmail
   *
   * @param UserInterface $user
   *
   * @return bool
   */
  protected function canChangeEmail(UserInterface $user): bool
  {
    return TwoFactorManager::METHOD_EMAIL !== $user->getTwoFactorMethod() || $this->isRoot();
  }

  /**
   * deleteBefore
   * Also called for each user by "delete all" (option truncate of the module).
   *
   * @param ObjectAdminEvent $event
   *
   * @return void
   *
   * @throws AccessDeniedException when the user deletes his own account or a user who has a role he does not have
   */
  protected function deleteBefore(ObjectAdminEvent $event): void
  {
    $user = $event->getObject();
    if ($user instanceof UserInterface && $user->getId() === $this->currentUser()?->getId())
    {
      throw new AccessDeniedException('You cannot delete your own account.');
    }
    if ($user instanceof UserInterface && !$this->canChangeRights($user))
    {
      throw new AccessDeniedException('You cannot delete a user who has roles you do not have.');
    }
  }

  /**
   * duplicateBefore
   * The copy has the password, the roles and the groups of the user.
   *
   * @param ObjectAdminEvent $event
   *
   * @return void
   *
   * @throws AccessDeniedException when the user copied has a role the current user does not have
   */
  protected function duplicateBefore(ObjectAdminEvent $event): void
  {
    $source = $event->getSource();
    if ($source instanceof UserInterface && !$this->canChangeRights($source))
    {
      throw new AccessDeniedException('You cannot duplicate a user who has roles you do not have.');
    }
  }

  /**
   * toggleBefore
   * Any column changed from the list, also one added by the application.
   *
   * @param ObjectAdminEvent $event
   *
   * @return void
   */
  protected function toggleBefore(ObjectAdminEvent $event): void
  {
    $user = $event->getObject();
    if ($user instanceof UserInterface)
    {
      $this->checkType($user);
      $this->checkRights($event->getModule(), $user);
    }
  }

  /**
   * @param string $type
   *
   * @return bool
   */
  protected function isTypeAllowed(string $type): bool
  {
    return $type === $this->defaultType();
  }

  /**
   * @return UserInterface|null
   */
  protected function currentUser(): ?UserInterface
  {
    $user = $this->tokenStorage->getToken()?->getUser();

    return $user instanceof UserInterface ? $user : null;
  }

  /**
   * isRoot
   * The role of the login too: when a user changes his own account, the user of the session already has the type being
   * saved.
   *
   * @return bool
   */
  protected function isRoot(): bool
  {
    return true === $this->currentUser()?->isSuperAdmin()
      && \in_array(UserInterface::ROLE_ROOT, $this->tokenStorage->getToken()?->getRoleNames() ?? [], true);
  }

  /**
   * A group is given by a user who has all its roles.
   *
   * @param GroupInterface $group
   *
   * @return bool
   */
  protected function canGiveGroup(GroupInterface $group): bool
  {
    if ($this->isRoot())
    {
      return true;
    }
    foreach ($group->getRolesArray() as $role)
    {
      if (!$this->authorizationChecker->isGranted($role))
      {
        return false;
      }
    }

    return true;
  }

  /**
   * A role is given by a user who has it.
   *
   * @param RoleInterface $role
   *
   * @return bool
   */
  protected function canGiveRole(RoleInterface $role): bool
  {
    if ($this->isRoot())
    {
      return true;
    }
    if (!$this->authorizationChecker->isGranted($role->getRole()))
    {
      return false;
    }

    return true;
  }

  /**
   * @return string
   */
  protected function alias(): string
  {
    return EntityQuery::ROOT_ALIAS;
  }

  /**
   * Options of a required text: never null (empty_data) and not blank.
   *
   * @param list<Constraint> $constraints With NotBlank
   *
   * @return array<string, mixed>
   */
  protected function requiredText(array $constraints = []): array
  {
    return ['required' => true, 'constraints' => [new NotBlank(), ...$constraints], 'form_options' => ['empty_data' => '']];
  }
}
