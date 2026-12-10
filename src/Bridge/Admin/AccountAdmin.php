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
use Austral\AdminBundle\Event\FormAdminEvent;
use Austral\AdminBundle\Event\ListAdminEvent;
use Austral\AdminBundle\Event\QueryAdminEvent;
use Austral\FormBundle\Field\PasswordField;
use Austral\FormBundle\Field\SelectField;
use Austral\FormBundle\Field\TextField;
use Austral\FormBundle\Layout\Fieldset;
use Austral\ListBundle\Column\ValueColumn;
use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Symfony\Component\Form\FormInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Validator\Constraints\UserPassword;
use Symfony\Component\Validator\Constraints\Callback;
use Symfony\Component\Validator\Constraints\NotBlank;
use Symfony\Component\Validator\Constraints\Regex;
use Symfony\Component\Validator\Context\ExecutionContextInterface;

/**
 * Austral Account Admin.
 *
 * Module "account": the page "my account" of admin-bundle (/me), the form of the module with the user of the session.
 * Every query of the module is restricted to that user: nobody reaches another account here, whatever his roles.
 * The fields: name, login, password (the current password required only to change it), language and theme of the
 * interface.
 * An application changes them as for any module: its own Admin class in the YAML of the module, or a listener of
 * AdminEvents::FORM_CONFIGURE.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
class AccountAdmin extends Admin
{
  /**
   * @param TokenStorageInterface $tokenStorage
   * @param list<string>          $languages    Languages of the interface
   */
  public function __construct(
    protected readonly TokenStorageInterface $tokenStorage,
    protected readonly array $languages = ['en', 'fr'],
  ) {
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
    if (!$event->getObject() instanceof UserInterface)
    {
      return;
    }
    $languages = [];
    foreach ($this->languages as $language)
    {
      $languages["choices.language.{$language}"] = $language;
    }
    $mapper = $event->getMapper();

    $mapper->addFieldset('interface', false, Fieldset::POSITION_RIGHT)
      ->add(SelectField::create('language', $languages, ['required' => true]))
      ->add(SelectField::create('interfaceTheme', [
        'choices.interfaceTheme.auto' => UserInterface::USER_INTERFACE_AUTO,
        'choices.interfaceTheme.light' => UserInterface::USER_INTERFACE_LIGHT,
        'choices.interfaceTheme.dark' => UserInterface::USER_INTERFACE_DARK,
      ]));

    $mapper->addFieldset('account', 'fieldset.account')
      ->addGroup('name')
        ->add(TextField::create('firstname'))
        ->add(TextField::create('lastname'))
      ->end()
      ->addGroup('login')
        ->add(TextField::create('username', self::requiredText()))
        ->add(TextField::create('email', self::requiredText()))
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
        'constraints' => [new Callback(self::validateCurrentPassword(...))],
      ]));
  }

  /**
   * validateCurrentPassword
   * The current password is checked only when a new password is given: the other fields of the account are saved
   * without it.
   *
   * @param mixed                     $value   The current password given in the form
   * @param ExecutionContextInterface $context
   *
   * @return void
   */
  public static function validateCurrentPassword(mixed $value, ExecutionContextInterface $context): void
  {
    $form = $context->getRoot();
    $user = $form instanceof FormInterface ? $form->getData() : null;
    if (!$user instanceof UserInterface || null === $user->getPlainPassword() || '' === $user->getPlainPassword())
    {
      return;
    }
    $context->getValidator()
      ->inContext($context)
      ->validate($value, new UserPassword(message: 'errors.currentPassword.invalid'));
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
   * @return array<string, mixed>
   */
  protected static function requiredText(): array
  {
    return ['required' => true, 'constraints' => [new NotBlank()], 'form_options' => ['empty_data' => '']];
  }
}
