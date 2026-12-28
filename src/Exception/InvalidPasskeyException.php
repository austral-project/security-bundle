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
 * Austral Invalid Passkey Exception: the response of the browser is not accepted. The message is for the log, never for the
 * user.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class InvalidPasskeyException extends \RuntimeException
{
  /**
   * InvalidPasskeyException constructor
   *
   * @param string          $message
   * @param \Throwable|null $previous
   */
  public function __construct(string $message = 'The passkey is invalid.', ?\Throwable $previous = null)
  {
    parent::__construct($message, 0, $previous);
  }
}
