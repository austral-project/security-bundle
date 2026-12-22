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
 * Austral Too Many Two Factor Attempts Exception: the user gave too many codes in the interval.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class TooManyTwoFactorAttemptsException extends \RuntimeException
{
  /**
   * TooManyTwoFactorAttemptsException constructor
   *
   * @param int             $interval Seconds of the interval of the attempts
   * @param \Throwable|null $previous
   */
  public function __construct(private readonly int $interval, ?\Throwable $previous = null)
  {
    parent::__construct('Too many two-factor codes, try again later.', 0, $previous);
  }

  /**
   * getInterval
   *
   * @return int Seconds after which a new code is accepted, at most
   */
  public function getInterval(): int
  {
    return $this->interval;
  }
}
