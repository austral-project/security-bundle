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
 * Austral Too Many Phone Registrations Exception: too many QR codes to add a passkey were asked from the same network.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class TooManyPhoneRegistrationsException extends \RuntimeException
{
  /**
   * TooManyPhoneRegistrationsException constructor
   *
   * @param int             $interval Seconds of the interval of the QR codes
   * @param \Throwable|null $previous
   */
  public function __construct(private readonly int $interval, ?\Throwable $previous = null)
  {
    parent::__construct('Too many QR codes to add a passkey, try again later.', 0, $previous);
  }

  /**
   * getInterval
   *
   * @return int Seconds after which a new QR code is accepted, at most
   */
  public function getInterval(): int
  {
    return $this->interval;
  }
}
