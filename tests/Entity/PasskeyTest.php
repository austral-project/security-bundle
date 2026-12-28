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

namespace Austral\SecurityBundle\Tests\Entity;

use Austral\SecurityBundle\Tests\Fixtures\Entity\Passkey;
use Austral\SecurityBundle\Tests\Fixtures\Entity\User;
use PHPUnit\Framework\TestCase;

final class PasskeyTest extends TestCase
{
  /**
   * testAPasskeyIsRegisteredOnce
   *
   * @return void
   */
  public function testAPasskeyIsRegisteredOnce(): void
  {
    $user = new User();
    $createdAt = new \DateTimeImmutable('2026-12-28 10:00:00');
    $passkey = new Passkey();
    self::assertSame($passkey, $passkey->register($user, 'hash', '{"key":1}', 'austral.test', 'Phone', $createdAt));

    self::assertMatchesRegularExpression('/^[0-9a-f-]{36}$/', $passkey->getId());
    self::assertSame($user, $passkey->getUser());
    self::assertSame('hash', $passkey->getCredentialHash());
    self::assertSame('{"key":1}', $passkey->getCredential());
    self::assertSame('austral.test', $passkey->getRelyingPartyId());
    self::assertSame('Phone', $passkey->getName());
    self::assertSame('Phone', (string) $passkey);
    self::assertSame($createdAt, $passkey->getCreatedAt());
    self::assertNull($passkey->getLastUsedAt());

    $this->expectException(\LogicException::class);
    $passkey->register(new User(), 'other', '{}', 'austral.test', 'Other', $createdAt);
  }

  /**
   * testAPasskeyWithoutUser
   *
   * @return void
   */
  public function testAPasskeyWithoutUser(): void
  {
    $this->expectException(\LogicException::class);
    new Passkey()->getUser();
  }

  /**
   * testTheCredentialIsNotInTheArray
   *
   * @return void
   */
  public function testTheCredentialIsNotInTheArray(): void
  {
    $user = new User();
    $passkey = new Passkey()->register($user, 'secret-hash', '{"secret":1}', 'austral.test', 'Phone', new \DateTimeImmutable('2026-12-28 10:00:00'));

    self::assertSame([
      'id' => $passkey->getId(),
      'user' => $user->getId(),
      'name' => 'Phone',
      'relyingPartyId' => 'austral.test',
      'createdAt' => '2026-12-28 10:00:00',
      'lastUsedAt' => null,
    ], $passkey->arrayObject());
  }

  /**
   * testNoSetterForAFormOrAnApi
   *
   * @return void
   */
  public function testNoSetterForAFormOrAnApi(): void
  {
    foreach (['User', 'CredentialHash', 'Credential', 'RelyingPartyId', 'Name', 'CreatedAt', 'LastUsedAt'] as $field)
    {
      self::assertFalse(method_exists(Passkey::class, "set{$field}"), $field);
    }
  }
}
