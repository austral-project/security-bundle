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

namespace Austral\SecurityBundle\Listener;

use Austral\SecurityBundle\Entity\User;
use Symfony\Component\Security\Http\Event\LoginSuccessEvent;

/**
 * Austral Login Listener.
 *
 * A login opens a session with the current roles of the user, also when his roles have just changed in the same request
 * (Security::login() after a change of the roles).
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class LoginListener
{
  /**
   * onLoginSuccess
   *
   * @param LoginSuccessEvent $event
   *
   * @return void
   */
  public function onLoginSuccess(LoginSuccessEvent $event): void
  {
    $user = $event->getUser();
    if ($user instanceof User)
    {
      $user->renewSessionRoles();
    }
  }
}
