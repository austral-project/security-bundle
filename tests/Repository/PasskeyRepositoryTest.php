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

namespace Austral\SecurityBundle\Tests\Repository;

use Austral\SecurityBundle\EntityManager\PasskeyEntityManager;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Passkey;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Role;
use Austral\SecurityBundle\Tests\Fixtures\SecurityKit;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use PHPUnit\Framework\TestCase;

/**
 * The passkeys in the database: PasskeyRepository and PasskeyEntityManager.
 */
final class PasskeyRepositoryTest extends TestCase
{
  /**
   * @var SecurityKit
   */
  private SecurityKit $kit;

  /**
   * setUp
   *
   * @return void
   */
  protected function setUp(): void
  {
    $this->kit = new SecurityKit();
  }

  /**
   * testThePasskeysOfAUser
   *
   * @return void
   */
  public function testThePasskeysOfAUser(): void
  {
    $jane = $this->kit->user('jane@austral.test');
    $john = $this->kit->user('john@austral.test');
    $this->kit->passkey($jane, 'Laptop', new \DateTimeImmutable('2026-12-28 12:00:00'));
    $this->kit->passkey($jane, 'Phone', new \DateTimeImmutable('2026-12-28 11:00:00'));
    $this->kit->clear();

    self::assertSame(['Phone', 'Laptop'], array_map('strval', $this->kit->passkeys->selectByUser($jane)), 'The oldest first.');
    self::assertTrue($this->kit->passkeys->hasPasskey($jane));
    self::assertSame([], $this->kit->passkeys->selectByUser($john));
    self::assertFalse($this->kit->passkeys->hasPasskey($john));
  }

  /**
   * testAPasskeyByItsCredential
   *
   * @return void
   */
  public function testAPasskeyByItsCredential(): void
  {
    $user = $this->kit->user('jane@austral.test');
    $passkey = $this->kit->passkey($user);
    $this->kit->clear();

    $found = $this->kit->passkeys->retrieveByCredentialHash($passkey->getCredentialHash());
    self::assertSame($passkey->getId(), $found?->getId());
    self::assertSame('jane@austral.test', $found->getUser()->getEmail());
    self::assertNull($this->kit->passkeys->retrieveByCredentialHash('unknown'));
  }

  /**
   * testACredentialIsSavedOnce
   *
   * @return void
   */
  public function testACredentialIsSavedOnce(): void
  {
    $this->kit->passkey($this->kit->user('jane@austral.test'));
    $john = $this->kit->user('john@austral.test');

    $this->expectException(UniqueConstraintViolationException::class);
    $this->kit->passkey($john);
  }

  /**
   * testThePasskeysAreRemovedWithTheirUser
   *
   * @return void
   */
  public function testThePasskeysAreRemovedWithTheirUser(): void
  {
    $connection = $this->kit->doctrine->getConnection();
    $connection->executeStatement('PRAGMA foreign_keys = ON');
    $user = $this->kit->user('jane@austral.test');
    $this->kit->passkey($user);

    $connection->executeStatement('DELETE FROM austral_security_user WHERE id = ?', [$user->getId()]);
    self::assertSame(0, (int) $connection->fetchOne('SELECT COUNT(*) FROM austral_security_passkey'));
  }

  /**
   * testTwoLoginsAtTheSameTimeDoNotSaveTheSameCounter
   *
   * @return void
   */
  public function testTwoLoginsAtTheSameTimeDoNotSaveTheSameCounter(): void
  {
    $hash = $this->kit->passkey($this->kit->user('jane@austral.test'))->getCredentialHash();
    $updates = 0;
    $this->kit->dispatcher->addListener('austral.entity_manager.update', static function () use (&$updates): void {
      ++$updates;
    });
    $this->kit->clear();
    $late = $this->kit->passkeys->retrieveByCredentialHash($hash);
    $this->kit->clear();
    $first = $this->kit->passkeys->retrieveByCredentialHash($hash);
    self::assertNotNull($late);
    self::assertNotNull($first);

    $usedAt = new \DateTimeImmutable('2026-12-28 12:00:00');
    self::assertTrue($this->kit->passkeys->saveUse($first, '{"counter":2}', $usedAt));
    self::assertSame('{"counter":2}', $first->getCredential());
    self::assertEquals($usedAt, $first->getLastUsedAt());
    self::assertFalse($this->kit->passkeys->saveUse($late, '{"counter":3}', new \DateTimeImmutable('2026-12-28 13:00:00')));
    $this->kit->clear();

    $saved = $this->kit->passkeys->retrieveByCredentialHash($hash);
    self::assertSame('{"counter":2}', $saved?->getCredential());
    self::assertEquals($usedAt, $saved->getLastUsedAt());
    self::assertSame(0, $updates, 'A login is not a change of the entity.');
  }

  /**
   * testASyncedPasskeyHasNoCounter
   *
   * @return void
   */
  public function testASyncedPasskeyHasNoCounter(): void
  {
    $passkey = $this->kit->passkey($this->kit->user('jane@austral.test'));

    self::assertTrue($this->kit->passkeys->saveUse($passkey, $passkey->getCredential(), new \DateTimeImmutable()));
    self::assertTrue($this->kit->passkeys->saveUse($passkey, $passkey->getCredential(), new \DateTimeImmutable()));
  }

  /**
   * testAPasskeyRemovedDuringTheLogin
   *
   * @return void
   */
  public function testAPasskeyRemovedDuringTheLogin(): void
  {
    $passkey = $this->kit->passkey($this->kit->user('jane@austral.test'));
    $repository = $this->kit->passkeys->getRepository();
    self::assertTrue($repository?->hasCredential($passkey->getId(), '{"counter":1}'));
    self::assertFalse($repository->hasCredential($passkey->getId(), '{"counter":2}'));
    $this->kit->clear();
    $this->kit->doctrine->getConnection()->executeStatement('DELETE FROM austral_security_passkey');

    self::assertFalse($repository->hasCredential($passkey->getId(), '{"counter":1}'));
    self::assertFalse($this->kit->passkeys->saveUse($passkey, $passkey->getCredential(), new \DateTimeImmutable()));
    self::assertFalse($this->kit->passkeys->saveUse($passkey, '{"counter":2}', new \DateTimeImmutable()));
  }

  /**
   * testTheClassMustBeAPasskey
   *
   * @return void
   */
  public function testTheClassMustBeAPasskey(): void
  {
    self::assertInstanceOf(Passkey::class, $this->kit->passkeys->create());

    $this->expectException(\LogicException::class);
    $this->expectExceptionMessage('PasskeyInterface');
    new PasskeyEntityManager($this->kit->doctrine, $this->kit->dispatcher, Role::class)->create();
  }
}
