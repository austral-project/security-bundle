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

namespace Austral\SecurityBundle\Exception;

/**
 * Austral Invalid Phone Registration Exception.
 *
 * A step of a passkey added on a phone (PhoneRegistrationManager) is refused: unknown or expired, another phone, another
 * network, wrong number.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class InvalidPhoneRegistrationException extends \RuntimeException
{
  /**
   * InvalidPhoneRegistrationException constructor
   *
   * @param string          $message
   * @param \Throwable|null $previous
   */
  public function __construct(string $message = 'The passkey cannot be added on the phone.', ?\Throwable $previous = null)
  {
    parent::__construct($message, 0, $previous);
  }
}
