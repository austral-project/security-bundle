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

namespace Austral\SecurityBundle\Tests\TwoFactor;

use Austral\SecurityBundle\Exception\TwoFactorKeyException;
use Austral\SecurityBundle\Tests\Fixtures\SecurityKit;
use Austral\SecurityBundle\TwoFactor\TwoFactorCipher;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class TwoFactorCipherTest extends TestCase
{
  /**
   * testASecretIsEncrypted
   *
   * @return void
   */
  public function testASecretIsEncrypted(): void
  {
    $cipher = new TwoFactorCipher(SecurityKit::ENCRYPTION_KEY);
    $encrypted = $cipher->encrypt('JBSWY3DPEHPK3PXP');

    self::assertStringNotContainsString('JBSWY3DPEHPK3PXP', $encrypted);
    self::assertStringNotContainsString('JBSWY3DPEHPK3PXP', (string) base64_decode($encrypted, true));
    self::assertSame('JBSWY3DPEHPK3PXP', $cipher->decrypt($encrypted));
    self::assertNotSame($encrypted, $cipher->encrypt('JBSWY3DPEHPK3PXP'), 'A new nonce each time.');
  }

  /**
   * testAFingerprintNeedsTheKey
   *
   * @return void
   */
  public function testAFingerprintNeedsTheKey(): void
  {
    $cipher = new TwoFactorCipher(SecurityKit::ENCRYPTION_KEY);

    self::assertSame($cipher->fingerprint('123456'), $cipher->fingerprint('123456'));
    self::assertNotSame($cipher->fingerprint('123456'), $cipher->fingerprint('123457'));
    self::assertNotSame($cipher->fingerprint('123456'), new TwoFactorCipher($this->otherKey())->fingerprint('123456'));
    self::assertNotSame(hash('sha256', '123456'), $cipher->fingerprint('123456'));
  }

  /**
   * testAnotherKeyDoesNotDecrypt
   *
   * @return void
   */
  public function testAnotherKeyDoesNotDecrypt(): void
  {
    $encrypted = new TwoFactorCipher(SecurityKit::ENCRYPTION_KEY)->encrypt('JBSWY3DPEHPK3PXP');

    $this->expectException(TwoFactorKeyException::class);
    $this->expectExceptionMessage('is not the key that encrypted it');
    new TwoFactorCipher($this->otherKey())->decrypt($encrypted);
  }

  /**
   * invalidValues
   *
   * @return iterable<string, array{string}>
   */
  public static function invalidValues(): iterable
  {
    yield 'empty' => [''];
    yield 'not base64' => ['not base64!'];
    yield 'too short' => [base64_encode('short')];
    yield 'not encrypted' => [base64_encode(str_repeat('a', 80))];
  }

  /**
   * testAnInvalidValueIsNotDecrypted
   *
   * @param string $value
   *
   * @return void
   */
  #[DataProvider('invalidValues')]
  public function testAnInvalidValueIsNotDecrypted(string $value): void
  {
    $this->expectException(TwoFactorKeyException::class);
    $this->expectExceptionMessage('cannot be decrypted');
    new TwoFactorCipher(SecurityKit::ENCRYPTION_KEY)->decrypt($value);
  }

  /**
   * invalidKeys
   *
   * @return iterable<string, array{string|null}>
   */
  public static function invalidKeys(): iterable
  {
    yield 'missing' => [null];
    yield 'empty' => [''];
    yield 'too short' => [base64_encode(str_repeat('k', 31))];
    yield 'too long' => [base64_encode(str_repeat('k', 33))];
    yield 'not base64' => [str_repeat('!', 44)];
  }

  /**
   * testAnInvalidKeyIsRefusedAtTheFirstUse
   *
   * @param string|null $key
   *
   * @return void
   */
  #[DataProvider('invalidKeys')]
  public function testAnInvalidKeyIsRefusedAtTheFirstUse(?string $key): void
  {
    $cipher = new TwoFactorCipher($key);

    foreach ([static fn (): string => $cipher->encrypt('secret'), static fn (): string => $cipher->fingerprint('123456')] as $use)
    {
      try
      {
        $use();
        self::fail('The key is refused.');
      }
      catch (TwoFactorKeyException $exception)
      {
        self::assertStringContainsString('"austral_security.two_factor.encryption_key" must be 32 random bytes in base64', $exception->getMessage());
      }
    }
  }

  /**
   * otherKey
   *
   * @return string
   */
  private function otherKey(): string
  {
    return base64_encode(str_repeat('o', 32));
  }
}
