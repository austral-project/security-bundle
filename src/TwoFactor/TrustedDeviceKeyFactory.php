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

use Lcobucci\JWT\Signer\Key;
use Lcobucci\JWT\Signer\Key\InMemory;

/**
 * Austral Trusted Device Key Factory: the key that signs the cookies of the trusted devices.
 *
 * Made from the secret of the application, for this use only: always 32 bytes, whatever the length of the secret.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class TrustedDeviceKeyFactory
{
  /**
   * create
   *
   * @param string|null $secret kernel.secret
   *
   * @return Key
   *
   * @throws \LogicException without secret: anybody could sign a trusted device
   */
  public static function create(#[\SensitiveParameter] ?string $secret): Key
  {
    if (null === $secret || '' === $secret)
    {
      throw new \LogicException('The trusted devices need the secret of the application: set "framework.secret" (APP_SECRET).');
    }

    return InMemory::plainText(hash_hmac('sha256', 'austral_security.two_factor.trusted_device', $secret, true));
  }
}
