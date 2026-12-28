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

namespace Austral\SecurityBundle\Event;

use Austral\SecurityBundle\Entity\Interfaces\PasskeyInterface;
use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Symfony\Contracts\EventDispatcher\Event;

/**
 * Austral Passkey Event: a passkey of a user was added or removed.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class PasskeyEvent extends Event
{
  /**
   * PasskeyEvent constructor
   *
   * @param UserInterface    $user
   * @param PasskeyInterface $passkey
   */
  public function __construct(
    private readonly UserInterface $user,
    private readonly PasskeyInterface $passkey,
  ) {
  }

  /**
   * getUser
   *
   * @return UserInterface
   */
  public function getUser(): UserInterface
  {
    return $this->user;
  }

  /**
   * getPasskey
   *
   * @return PasskeyInterface
   */
  public function getPasskey(): PasskeyInterface
  {
    return $this->passkey;
  }
}
