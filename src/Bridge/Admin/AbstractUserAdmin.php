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
use Austral\SecurityBundle\TwoFactor\TwoFactorManager;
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
 * root, and gives only the groups whose roles he has; nobody deletes or disables his own account here,
 * nor changes his own login and password ("my account").
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
abstract class AbstractUserAdmin extends Admin
{
  /**
   * @param TokenStorageInterface         $tokenStorage
   * @param AuthorizationCheckerInterface $authorizationChecker
   * @param class-string<GroupInterface>  $groupClass
   * @param class-string<RoleInterface>   $roleClass
   * @param list<string>                  $languages            Languages of the interface
   * @param AdminUrlGenerator|null        $urls
   * @param bool                          $twoFactorEnabled     austral_admin.security.two_factor
   */
  public function __construct(
    protected readonly TokenStorageInterface $tokenStorage,
    protected readonly AuthorizationCheckerInterface $authorizationChecker,
    protected readonly string $groupClass,
    protected readonly string $roleClass,
    protected readonly array $languages = ['en', 'fr'],
    protected readonly ?AdminUrlGenerator $urls = null,
    protected readonly bool $twoFactorEnabled = false,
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
        'granted' => static fn (object|array|null $user = null): bool => $user instanceof UserInterface && $user->getId() !== $current?->getId() && $toggle['granted']($user),
      ]));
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
    $self = $user->getId() === $this->currentUser()?->getId();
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
      ], ['label' => 'fields.enabled.entitled', 'visible' => !$self]))
      ->add(SelectField::create('language', $languages));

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
      $email = $this->requiredText([new Email(mode: Email::VALIDATION_MODE_HTML5)]);
      $email['form_options']['disabled'] = !$this->canChangeEmail($user);
      $mapper->addFieldset('password', 'fieldset.connexionInformation')
        ->addGroup('login')
          ->add(TextField::create('username', $this->requiredText()))
          ->add(TextField::create('email', $email))
        ->end()
        ->add(PasswordField::create('plainPassword', [
          'auto_constraints' => false,
          'required' => $event->isCreate(),
          'constraints' => $constraints,
        ]));
    }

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
        'query_builder' => fn (EntityRepository $repository): QueryBuilder => $repository->createQueryBuilder('g')->orderBy('g.name', 'ASC'),
        'choice_filter' => fn (?GroupInterface $group): bool => null === $group || $this->canGiveGroup($group),
      ],
    ]));

    $this->configureTypeFields($event);
    $this->configureTwoFactorAction($event, $user);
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
    $this->checkLogin($event, $user);
    if ($event->isCreate() || !$this->isTypeAllowed($user->getTypeUser()))
    {
      $user->setTypeUser($this->isTypeAllowed($user->getTypeUser()) ? $user->getTypeUser() : $this->defaultType());
    }
    if (UserInterface::USER_TYPE_ROOT === $user->getTypeUser() && !$this->isRoot())
    {
      throw new AccessDeniedException('Only a root user gives the type root.');
    }
    // The groups the user cannot give are not in the form: the ones the account had are given back.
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
   * @throws AccessDeniedException when the user changes his own login here, or the email of a user who receives his
   *                               two-factor codes by email without being root
   */
  protected function checkLogin(FormAdminEvent $event, UserInterface $user): void
  {
    if ($event->isCreate())
    {
      return;
    }
    $original = $event->getModule()->getEntityManager()->getDoctrineEntityManager()->getUnitOfWork()->getOriginalEntityData($user);
    $emailChanged = ($original['email'] ?? null) !== $user->getEmail();
    if ($user->getId() === $this->currentUser()?->getId()
      && ($emailChanged || ($original['username'] ?? null) !== $user->getUsername() || !\in_array($user->getPlainPassword(), [null, ''], true)))
    {
      throw new AccessDeniedException('You change your own login and password in "my account".');
    }
    if ($emailChanged && !$this->canChangeEmail($user))
    {
      throw new AccessDeniedException('Only a root user changes the email that receives the two-factor codes of a user.');
    }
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
   * @param ObjectAdminEvent $event
   *
   * @return void
   */
  protected function deleteBefore(ObjectAdminEvent $event): void
  {
    $user = $event->getObject();
    if ($user instanceof UserInterface && $user->getId() === $this->currentUser()?->getId())
    {
      throw new AccessDeniedException('You cannot delete your own account.');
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
   * @return bool
   */
  protected function isRoot(): bool
  {
    return true === $this->currentUser()?->isSuperAdmin();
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
   * A role is given by a user who has all its roles.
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
    if (!$this->authorizationChecker->isGranted($role))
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
