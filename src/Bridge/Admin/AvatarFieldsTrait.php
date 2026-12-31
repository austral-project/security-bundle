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

use Austral\FormBundle\Field\ColorField;
use Austral\FormBundle\Field\UploadField;
use Austral\FormBundle\Layout\Fieldset;
use Austral\FormBundle\Mapper\FormMapper;
use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Symfony\Component\Validator\Constraints\Regex;

/**
 * Austral Avatar Fields Trait.
 *
 * The picture of a user and the color of his initials, shown without picture: "my account", users and administrators.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
trait AvatarFieldsTrait
{
  /**
   * addAvatarFields
   * On the right of the form.
   *
   * @param FormMapper $mapper
   *
   * @return void
   */
  protected function addAvatarFields(FormMapper $mapper): void
  {
    $mapper->addFieldset('avatar', 'fields.avatar.entitled', Fieldset::POSITION_RIGHT)
      ->add(ColorField::create('avatarColor', [
        'helper' => 'helpers.avatarColor',
        'colorpicker_options' => ['components' => ['palette' => false, 'hue' => false, 'preview' => false, 'opacity' => false, 'interaction' => ['clear' => false]]],
        'constraints' => [new Regex(pattern: UserInterface::AVATAR_COLOR_PATTERN, message: 'errors.avatarColor')],
      ]))
      ->add(UploadField::create('avatar', ['label' => 'fields.avatarPicture.entitled', 'block_size' => UploadField::BLOCK_SIZE_LIGHT]));
  }
}
