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

use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Symfony\Contracts\EventDispatcher\Event;

/**
 * Austral Two Factor Event: the two-factor authentication of a user was enabled, changed or disabled.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class TwoFactorEvent extends Event
{
  /**
   * TwoFactorEvent constructor
   *
   * @param UserInterface $user
   * @param string|null   $method         Method of the user now, null when disabled
   * @param string|null   $previousMethod
   */
  public function __construct(
    private readonly UserInterface $user,
    private readonly ?string $method,
    private readonly ?string $previousMethod,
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
   * getMethod
   *
   * @return string|null
   */
  public function getMethod(): ?string
  {
    return $this->method;
  }

  /**
   * getPreviousMethod
   *
   * @return string|null
   */
  public function getPreviousMethod(): ?string
  {
    return $this->previousMethod;
  }
}
