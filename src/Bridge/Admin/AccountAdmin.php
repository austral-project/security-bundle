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
use Austral\AdminBundle\Event\FormAdminEvent;
use Austral\AdminBundle\Event\ListAdminEvent;
use Austral\AdminBundle\Event\QueryAdminEvent;
use Austral\FormBundle\Field\PasswordField;
use Austral\FormBundle\Field\SelectField;
use Austral\FormBundle\Field\SwitchField;
use Austral\FormBundle\Field\TextField;
use Austral\FormBundle\Layout\Fieldset;
use Austral\ListBundle\Column\ValueColumn;
use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\TwoFactor\TwoFactorManager;
use Austral\SecurityBundle\Validator\UniqueLogin;
use Symfony\Component\Form\FormInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;
use Symfony\Component\Security\Core\Validator\Constraints\UserPassword;
use Symfony\Component\Validator\Constraint;
use Symfony\Component\Validator\Constraints\Callback;
use Symfony\Component\Validator\Constraints\Email;
use Symfony\Component\Validator\Constraints\NotBlank;
use Symfony\Component\Validator\Constraints\Regex;
use Symfony\Component\Validator\Context\ExecutionContextInterface;

/**
 * Austral Account Admin.
 *
 * Module "account": the page "my account" of admin-bundle (/me), the form of the module with the user of the session.
 * Every query of the module is restricted to that user: nobody reaches another account here, whatever his roles.
 * The fields: name, login, password (the current password required only to change it or the email), language and theme
 * of the interface, picture and color of the avatar. With a two-factor method: a box to forget the trusted devices.
 * An application changes them as for any module: its own Admin class in the YAML of the module, or a listener of
 * AdminEvents::FORM_CONFIGURE.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
class AccountAdmin extends Admin
{
  use AvatarFieldsTrait;

  /**
   * @param TokenStorageInterface $tokenStorage
   * @param list<string>          $languages    Languages of the interface
   * @param TwoFactorManager|null $twoFactor    Null without SchebTwoFactorBundle
   */
  public function __construct(
    protected readonly TokenStorageInterface $tokenStorage,
    protected readonly array $languages = ['en', 'fr'],
    protected readonly ?TwoFactorManager $twoFactor = null,
  ) {
  }

  /**
   * @return array<string, string>
   */
  public function getEvents(): array
  {
    return [
      AdminEvents::FORM_SAVE_BEFORE => 'formSaveBefore',
      AdminEvents::FORM_SAVE_AFTER => 'formSaveAfter',
    ];
  }

  /**
   * @param QueryAdminEvent $event
   *
   * @return void
   */
  public function configureQuery(QueryAdminEvent $event): void
  {
    $user = $this->currentUser();
    $queryBuilder = $event->getQueryBuilder();
    if (null === $user)
    {
      $queryBuilder->andWhere('1 = 0');

      return;
    }
    $queryBuilder->andWhere($event->getRootAlias().'.id = :austral_admin_account_user')
      ->setParameter('austral_admin_account_user', $user->getId());
  }

  /**
   * The list of the module shows the user of the session only (configureQuery).
   *
   * @param ListAdminEvent $event
   *
   * @return void
   */
  public function configureListMapper(ListAdminEvent $event): void
  {
    $event->getMapper()
      ->add(new ValueColumn('username'))
      ->add(new ValueColumn('email'));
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
    $languages = [];
    foreach ($this->languages as $language)
    {
      $languages["choices.language.{$language}"] = $language;
    }
    $mapper = $event->getMapper();
    // Before the form is submitted: the email of the database
    $email = $user->getEmail();

    $mapper->addFieldset('interface', false, Fieldset::POSITION_RIGHT)
      ->add(SelectField::create('language', $languages, ['required' => true]))
      ->add(SelectField::create('interfaceTheme', [
        'choices.interfaceTheme.auto' => UserInterface::USER_INTERFACE_AUTO,
        'choices.interfaceTheme.light' => UserInterface::USER_INTERFACE_LIGHT,
        'choices.interfaceTheme.dark' => UserInterface::USER_INTERFACE_DARK,
      ]));

    $this->addAvatarFields($mapper);

    $mapper->addFieldset('account', 'fieldset.account')
      ->addGroup('name')
        ->add(TextField::create('firstname', ['attr' => ['autocomplete' => 'given-name']]))
        ->add(TextField::create('lastname', ['attr' => ['autocomplete' => 'family-name']]))
      ->end()
      ->addGroup('login')
        ->add(TextField::create('username', $this->requiredText([new UniqueLogin(userId: $user->getId())]) + ['attr' => ['autocomplete' => 'username']]))
        ->add(TextField::create('email', $this->requiredText([new Email(mode: Email::VALIDATION_MODE_HTML5), new UniqueLogin(userId: $user->getId())]) + ['attr' => ['autocomplete' => 'email']]))
      ->end();

    $mapper->addFieldset('password', 'fieldset.password')
      ->add(PasswordField::create('plainPassword', [
        'auto_constraints' => false,
        'constraints' => [new Regex(pattern: PasswordField::MATCH_DEFAULT, message: 'errors.plainPassword.regex')],
        'helper' => 'helpers.plainPassword.keep',
      ]))
      ->add(PasswordField::create('currentPassword', [
        'repeat' => false,
        'mapped' => false,
        'required' => false,
        'auto_constraints' => false,
        'attr' => ['autocomplete' => 'current-password'],
        'helper' => 'helpers.currentPassword',
        'constraints' => [new Callback(static fn (mixed $value, ExecutionContextInterface $context) => self::validateCurrentPassword($value, $context, $email))],
      ]))
      ->add(SwitchField::create('forgetTrustedDevices', [
        'mapped' => false,
        'appearance' => SwitchField::APPEARANCE_CHECKBOX,
        'helper' => 'helpers.forgetTrustedDevices',
        'visible' => null !== $this->twoFactor && null !== $user->getTwoFactorMethod(),
      ]));
  }

  /**
   * validateCurrentPassword
   * The current password is checked when a new password is given or when the email changes (the password reset, the
   * login link and the two-factor codes are sent to it): the other fields of the account are saved without it.
   *
   * @param mixed                     $value   The current password given in the form
   * @param ExecutionContextInterface $context
   * @param string                    $email   The email before the form
   *
   * @return void
   */
  public static function validateCurrentPassword(mixed $value, ExecutionContextInterface $context, string $email): void
  {
    $form = $context->getRoot();
    $user = $form instanceof FormInterface ? $form->getData() : null;
    if (!$user instanceof UserInterface || ($user->getEmail() === $email && \in_array($user->getPlainPassword(), [null, ''], true)))
    {
      return;
    }
    $context->getValidator()
      ->inContext($context)
      ->validate($value, new UserPassword(message: 'errors.currentPassword.invalid'));
  }

  /**
   * formSaveBefore
   * The current password again: a form sent with some of its fields only (PATCH, mcp-bundle) does not validate the
   * fields left out.
   *
   * @param FormAdminEvent $event
   *
   * @return void
   *
   * @throws AccessDeniedException when the email or the password changes without the current password
   */
  protected function formSaveBefore(FormAdminEvent $event): void
  {
    $user = $event->getObject();
    if (!$user instanceof UserInterface)
    {
      return;
    }
    $original = $event->getModule()->getEntityManager()->getDoctrineEntityManager()->getUnitOfWork()->getOriginalEntityData($user);
    if (($original['email'] ?? null) === $user->getEmail() && \in_array($user->getPlainPassword(), [null, ''], true))
    {
      return;
    }
    // A wrong password makes the form invalid: it is never saved
    $form = $event->getForm();
    $field = null !== $form && $form->has('currentPassword') ? $form->get('currentPassword') : null;
    if (null === $field || !$field->isSubmitted() || \in_array($field->getData(), [null, ''], true))
    {
      throw new AccessDeniedException('The email and the password of an account are changed with its current password.');
    }
  }

  /**
   * formSaveAfter
   * The trusted devices are forgotten when the box is checked.
   *
   * @param FormAdminEvent $event
   *
   * @return void
   */
  protected function formSaveAfter(FormAdminEvent $event): void
  {
    $user = $event->getObject();
    $form = $event->getForm();
    if ($user instanceof UserInterface && null !== $form && $form->has('forgetTrustedDevices') && true === $form->get('forgetTrustedDevices')->getData())
    {
      $this->twoFactor?->forgetTrustedDevices($user);
    }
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
   * @param list<Constraint> $constraints With NotBlank
   *
   * @return array<string, mixed>
   */
  protected function requiredText(array $constraints = []): array
  {
    return ['required' => true, 'constraints' => [new NotBlank(), ...$constraints], 'form_options' => ['empty_data' => '']];
  }
}
