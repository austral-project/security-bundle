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
 * Austral Login Conflict Exception: a user is saved with a username or an email that is the id, the email or the username of
 * another account. The message gives the id of the user saved, never the value.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class LoginConflictException extends \RuntimeException
{
  /**
   * LoginConflictException constructor
   *
   * @param string          $userId   Id of the user saved
   * @param \Throwable|null $previous
   */
  public function __construct(string $userId, ?\Throwable $previous = null)
  {
    parent::__construct(\sprintf('The username or the email of the user "%s" is the id, the email or the username of another account.', $userId), 0, $previous);
  }
}
