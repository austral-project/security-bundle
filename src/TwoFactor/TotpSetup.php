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

namespace Austral\SecurityBundle\TwoFactor;

/**
 * Austral Totp Setup: what the authenticator application needs, shown to the user while he activates it.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final readonly class TotpSetup
{
  /**
   * TotpSetup constructor
   *
   * @param string $secret Key to type in the application (base32)
   * @param string $uri    Content of the QR code (otpauth://)
   */
  public function __construct(
    #[\SensitiveParameter] public string $secret,
    #[\SensitiveParameter] public string $uri,
  ) {
  }
}
