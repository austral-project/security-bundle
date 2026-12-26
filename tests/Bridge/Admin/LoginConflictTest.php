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

namespace Austral\SecurityBundle\Tests\Bridge\Admin;

use Austral\SecurityBundle\Exception\LoginConflictException;
use Austral\SecurityBundle\Tests\Fixtures\Entity\User;

/**
 * A username or an email of the forms of the users, of the administrators and of "my account" is not the id, the email or
 * the username of another account: the form is refused with a message, nothing is saved.
 */
final class LoginConflictTest extends AdminWebTestCase
{
  private const string MESSAGE = 'This value is already the login of another account.';

  /**
   * testANewUserWithTheLoginOfRoot
   *
   * @return void
   */
  public function testANewUserWithTheLoginOfRoot(): void
  {
    $this->login('root');
    foreach ([
      ['form[username]' => 'Root@austral.dev', 'form[email]' => 'attacker@austral.dev'],
      ['form[username]' => 'attacker', 'form[email]' => 'ROOT@austral.dev'],
      ['form[username]' => $this->findUser('root')->getId(), 'form[email]' => 'attacker@austral.dev'],
    ] as $values)
    {
      $crawler = $this->client->request('GET', '/austral-admin/security/users/new');
      $crawler = $this->client->submit($crawler->filter('form[name="form"]')->form($values + [
        'form[plainPassword][first]' => 'Abcdefg1',
        'form[plainPassword][second]' => 'Abcdefg1',
      ]));

      self::assertResponseStatusCodeSame(422, (string) $values['form[username]']);
      self::assertStringContainsString(self::MESSAGE, $crawler->filter('[id$="_errors"]')->text());
    }
    $this->doctrine()->clear();
    self::assertNull($this->doctrine()->getRepository(User::class)->findOneBy(['email' => 'attacker@austral.dev']));
  }

  /**
   * testTheUsernameOfAnotherUserChangedToTheEmailOfRoot
   *
   * @return void
   */
  public function testTheUsernameOfAnotherUserChangedToTheEmailOfRoot(): void
  {
    $this->login('root');
    $admin = $this->findUser('admin');
    $crawler = $this->client->request('GET', "/austral-admin/security/admin-users/{$admin->getId()}/edit");
    $crawler = $this->client->submit($crawler->filter('form[name="form"]')->form(['form[username]' => 'root@austral.dev']));

    self::assertResponseStatusCodeSame(422);
    self::assertSame(self::MESSAGE, trim($crawler->filter('#form_username_errors')->text()));
    $this->doctrine()->clear();
    self::assertSame('admin', $this->findUser('admin')->getUsername());
  }

  /**
   * testTheLoginOfTheAccountItselfIsKept
   * The form of a user saved again with his own username and email, his username being his email.
   *
   * @return void
   */
  public function testTheLoginOfTheAccountItselfIsKept(): void
  {
    $this->login('root');
    $admin = $this->findUser('admin');
    $crawler = $this->client->request('GET', "/austral-admin/security/admin-users/{$admin->getId()}/edit");
    $this->client->submit($crawler->filter('form[name="form"]')->form(['form[username]' => 'Admin@austral.dev']));

    self::assertResponseRedirects();
    $this->doctrine()->clear();
    self::assertSame('Admin@austral.dev', $this->doctrine()->getRepository(User::class)->find($admin->getId())?->getUsername());
  }

  /**
   * testMyAccountWithTheEmailOfAnotherUser
   *
   * @return void
   */
  public function testMyAccountWithTheEmailOfAnotherUser(): void
  {
    $this->login('root');
    $root = $this->findUser('root');
    $crawler = $this->client->request('GET', "/austral-admin/account/{$root->getId()}/edit");
    $crawler = $this->client->submit($crawler->filter('form[name="form"]')->form(['form[username]' => 'Editor@austral.dev']));

    self::assertResponseStatusCodeSame(422);
    self::assertSame(self::MESSAGE, trim($crawler->filter('#form_username_errors')->text()));
    $this->doctrine()->clear();
    self::assertSame('root', $this->findUser('root')->getUsername());
  }

  /**
   * testTheDatabaseRefusesAConflictThatSkipsTheForms
   * The listener of Doctrine is registered by the bundle: an import that skips the forms stops before the database.
   *
   * @return void
   */
  public function testTheDatabaseRefusesAConflictThatSkipsTheForms(): void
  {
    $user = new User();
    $user->setUsername('root@austral.dev')->setEmail('attacker@austral.dev')->setPassword('secret');
    $this->doctrine()->persist($user);

    $this->expectException(LoginConflictException::class);
    $this->doctrine()->flush();
  }
}
