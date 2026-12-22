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
 * Austral Invalid Two Factor Code Exception: the code is wrong, expired or already used.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class InvalidTwoFactorCodeException extends \RuntimeException
{
  /**
   * InvalidTwoFactorCodeException constructor
   *
   * @param string          $message
   * @param \Throwable|null $previous
   */
  public function __construct(string $message = 'The two-factor code is invalid, expired or already used.', ?\Throwable $previous = null)
  {
    parent::__construct($message, 0, $previous);
  }
}
