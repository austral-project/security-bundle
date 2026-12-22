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
 * Austral Two Factor Email Code Requested Event.
 *
 * The code must be sent to the email of the user: only its fingerprint is saved.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class TwoFactorEmailCodeRequestedEvent extends Event
{
  /**
   * TwoFactorEmailCodeRequestedEvent constructor
   *
   * @param UserInterface      $user
   * @param string             $code
   * @param \DateTimeImmutable $expiresAt
   */
  public function __construct(
    private readonly UserInterface $user,
    #[\SensitiveParameter] private readonly string $code,
    private readonly \DateTimeImmutable $expiresAt,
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
   * getCode
   *
   * @return string
   */
  public function getCode(): string
  {
    return $this->code;
  }

  /**
   * getExpiresAt
   *
   * @return \DateTimeImmutable
   */
  public function getExpiresAt(): \DateTimeImmutable
  {
    return $this->expiresAt;
  }
}
