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

use Austral\AdminBundle\Event\FormAdminEvent;
use Austral\AdminBundle\Module\ContentLanguages;
use Austral\FormBundle\Field\SelectField;
use Austral\SecurityBundle\Entity\Interfaces\GroupInterface;
use Symfony\Contracts\Translation\TranslatorInterface;

/**
 * Austral Group Form Listener.
 *
 * The field "Languages" of the form of a group, on a site with two languages of the content or more: the languages of
 * its users (UserContentLanguageScope). No language: the group does not restrict them. Only a user who is not restricted
 * himself sees the field: a contributor of some languages could otherwise give the others to a group, or empty the field
 * and give them all.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class GroupFormListener
{
  /**
   * Name of the fieldset of the scopes in the form of a group.
   */
  public const string FIELDSET = 'scope';

  /**
   * GroupFormListener constructor
   *
   * @param ContentLanguages    $contentLanguages
   * @param TranslatorInterface $translator
   */
  public function __construct(
    private readonly ContentLanguages $contentLanguages,
    private readonly TranslatorInterface $translator,
  ) {
  }

  /**
   * formConfigure
   * Listener of austral.admin.form.configure.
   *
   * @param FormAdminEvent $event
   *
   * @return void
   */
  public function formConfigure(FormAdminEvent $event): void
  {
    if (!$event->getObject() instanceof GroupInterface || \count($this->contentLanguages->configured()) < 2 || $this->contentLanguages->isRestricted())
    {
      return;
    }
    $event->getMapper()->addFieldset(self::FIELDSET, 'fieldset.scope')
      ->add(SelectField::create('scopeLanguages', $this->choices(), [
        'multiple' => true,
        'helper' => 'fields.scopeLanguages.information',
        'getter' => static fn (GroupInterface $group): array => $group->getScope(UserContentLanguageScope::KIND),
        'setter' => static function (GroupInterface $group, mixed $languages): void {
          $group->setScope(UserContentLanguageScope::KIND, \is_array($languages) ? $languages : []);
        },
        'form_options' => ['choice_translation_domain' => false],
      ]));
  }

  /**
   * choices
   * The languages of the content, named as in the selector of the languages of the admin (choices.language.<language>,
   * else the language).
   *
   * @return array<string, string> Name => language
   */
  public function choices(): array
  {
    $choices = [];
    foreach ($this->contentLanguages->configured() as $language)
    {
      $key = "choices.language.{$language}";
      $name = $this->translator->trans($key, [], 'austral');
      $choices[$key === $name ? $language : $name] = $language;
    }

    return $choices;
  }
}
