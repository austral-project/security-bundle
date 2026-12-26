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

namespace Austral\SecurityBundle\Tests\Listener;

use Austral\SecurityBundle\Exception\LoginConflictException;
use Austral\SecurityBundle\Listener\LoginConflictListener;
use Austral\SecurityBundle\Tests\Fixtures\Entity\User;
use Austral\SecurityBundle\Tests\Fixtures\SecurityKit;
use Doctrine\ORM\Events;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * The last check before the database, for the users saved without the forms (API, import): a username or an email that is
 * new or changed is not the id, the email or the username of another account.
 */
#[CoversClass(LoginConflictListener::class)]
#[CoversClass(LoginConflictException::class)]
final class LoginConflictListenerTest extends TestCase
{
  private SecurityKit $kit;

  protected function setUp(): void
  {
    $this->kit = new SecurityKit();
    $this->kit->doctrine->getEventManager()->addEventListener([Events::onFlush], new LoginConflictListener());
  }

  /**
   * testTheAttackIsRefused
   * The username of a new user is the email of root: refused, nothing is saved.
   *
   * @return void
   */
  public function testTheAttackIsRefused(): void
  {
    $this->kit->user('root@austral.dev', 'secret', 'root');
    $this->kit->clear();

    $attacker = new User();
    $attacker->setEmail('attacker@austral.dev')->setUsername(' ROOT@austral.dev')->setPassword('secret');
    $this->kit->doctrine->persist($attacker);
    try
    {
      $this->kit->doctrine->flush();
      self::fail('LoginConflictException expected.');
    }
    catch (LoginConflictException $exception)
    {
      self::assertStringContainsString($attacker->getId(), $exception->getMessage());
      self::assertStringNotContainsString('root@austral.dev', $exception->getMessage(), 'The value is not in the logs.');
    }
    $this->kit->clear();
    self::assertNull($this->kit->users->retrieveUserById($attacker->getId()));
  }

  /**
   * testAChangedLoginIsChecked
   * The email of a user changed to the username of another one, then to the id of another one.
   *
   * @return void
   */
  public function testAChangedLoginIsChecked(): void
  {
    $root = $this->kit->user('root@austral.dev', 'secret', 'root');
    $jane = $this->kit->user('jane@austral.dev', 'secret', 'jane');

    foreach (['Root', $root->getId()] as $value)
    {
      $jane->setEmail($value);
      try
      {
        $this->kit->doctrine->flush();
        self::fail("LoginConflictException expected for {$value}.");
      }
      catch (LoginConflictException)
      {
        $this->addToAssertionCount(1);
      }
    }
  }

  /**
   * testTwoNewUsersOfTheSameFlush
   *
   * @return void
   */
  public function testTwoNewUsersOfTheSameFlush(): void
  {
    $jane = new User();
    $jane->setEmail('jane@austral.dev')->setUsername('jane')->setPassword('secret');
    $john = new User();
    $john->setEmail('john@austral.dev')->setUsername('JANE@austral.dev')->setPassword('secret');
    $this->kit->doctrine->persist($jane);
    $this->kit->doctrine->persist($john);

    $this->expectException(LoginConflictException::class);
    $this->kit->doctrine->flush();
  }

  /**
   * testTheLoginsCanBeSwappedInOneFlush
   * The values of the users of the flush are those in memory: a value given back by another user of the same flush is free
   * (in another case, the unique index of the database is checked before the other update).
   *
   * @return void
   */
  public function testTheLoginsCanBeSwappedInOneFlush(): void
  {
    $jane = $this->kit->user('jane@austral.dev', 'secret', 'jane');
    $john = $this->kit->user('john@austral.dev', 'secret', 'john');

    $jane->setUsername('janet');
    $john->setUsername('JANE');
    $this->kit->doctrine->flush();
    $this->kit->clear();

    self::assertSame('JANE', $this->kit->users->retrieveUserById($john->getId())?->getUsername());
  }

  /**
   * testTheLoginOfADeletedUserIsFree
   * In another case: Doctrine inserts before it deletes, the unique index would refuse the same value.
   *
   * @return void
   */
  public function testTheLoginOfADeletedUserIsFree(): void
  {
    $jane = $this->kit->user('jane@austral.dev', 'secret', 'jane');
    $john = new User();
    $john->setEmail('john@austral.dev')->setUsername('JANE')->setPassword('secret');
    $this->kit->doctrine->remove($jane);
    $this->kit->doctrine->persist($john);
    $this->kit->doctrine->flush();
    $this->kit->clear();

    self::assertSame($john->getId(), $this->kit->users->retrieveByLogin('JANE')?->getId());
  }

  /**
   * testTheValuesOfTheUserItselfAndTheOtherChanges
   * His username can be his email, and a user saved for another change is not checked again.
   *
   * @return void
   */
  public function testTheValuesOfTheUserItselfAndTheOtherChanges(): void
  {
    $jane = $this->kit->user('jane@austral.dev', 'secret', 'Jane@Austral.dev');
    $jane->setFirstname('Jane')->setEmail(' jane@austral.dev');
    $this->kit->doctrine->flush();
    $this->kit->clear();

    self::assertSame('Jane', $this->kit->users->retrieveUserById($jane->getId())?->getFirstname());
  }
}
