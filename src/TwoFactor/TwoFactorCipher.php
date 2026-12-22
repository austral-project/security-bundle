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

use Austral\SecurityBundle\Exception\TwoFactorKeyException;

/**
 * Austral Two Factor Cipher.
 *
 * Encrypts the secrets of the authenticator applications (sodium secretbox) and makes the fingerprints of the codes
 * (HMAC-SHA256), with a key of its own (austral_security.two_factor.encryption_key): a copy of the database gives
 * neither the secrets nor the codes. The key is read at the first use only. Without the key that encrypted them, the
 * secrets and the recovery codes are lost: the two-factor authentication of the users has to be reset.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class TwoFactorCipher
{
  /**
   * TwoFactorCipher constructor
   *
   * @param string|null $encryptionKey 32 random bytes in base64
   */
  public function __construct(#[\SensitiveParameter] private readonly ?string $encryptionKey)
  {
  }

  /**
   * encrypt
   *
   * @param string $value
   *
   * @return string
   */
  public function encrypt(#[\SensitiveParameter] string $value): string
  {
    $nonce = random_bytes(\SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

    return base64_encode($nonce.sodium_crypto_secretbox($value, $nonce, $this->key('secret')));
  }

  /**
   * decrypt
   *
   * @param string $value
   *
   * @return string
   *
   * @throws TwoFactorKeyException when the value was not encrypted with this key
   */
  public function decrypt(string $value): string
  {
    $decoded = base64_decode($value, true);
    $decrypted = false;
    if (false !== $decoded && \strlen($decoded) > \SODIUM_CRYPTO_SECRETBOX_NONCEBYTES + \SODIUM_CRYPTO_SECRETBOX_MACBYTES)
    {
      $nonce = substr($decoded, 0, \SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
      $decrypted = sodium_crypto_secretbox_open(substr($decoded, \SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), $nonce, $this->key('secret'));
    }
    if (false === $decrypted)
    {
      throw new TwoFactorKeyException('The two-factor secret cannot be decrypted: "austral_security.two_factor.encryption_key" is not the key that encrypted it.');
    }

    return $decrypted;
  }

  /**
   * fingerprint
   *
   * @param string $value
   *
   * @return string
   */
  public function fingerprint(#[\SensitiveParameter] string $value): string
  {
    return hash_hmac('sha256', $value, $this->key('fingerprint'));
  }

  /**
   * key
   * A key by usage, made from the key of the configuration.
   *
   * @param string $usage
   *
   * @return string
   *
   * @throws TwoFactorKeyException when the key is missing or is not 32 bytes in base64
   */
  private function key(string $usage): string
  {
    $key = base64_decode($this->encryptionKey ?? '', true);
    if (false === $key || \SODIUM_CRYPTO_SECRETBOX_KEYBYTES !== \strlen($key))
    {
      throw new TwoFactorKeyException('"austral_security.two_factor.encryption_key" must be 32 random bytes in base64: generate it with "openssl rand -base64 32" and keep it out of the repository.');
    }

    return hash_hmac('sha256', "austral_security.two_factor.{$usage}", $key, true);
  }
}
