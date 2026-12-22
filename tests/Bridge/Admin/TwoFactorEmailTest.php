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

use Austral\SecurityBundle\EntityManager\Interfaces\UserEntityManagerInterface;
use Austral\SecurityBundle\TwoFactor\TwoFactorManager;
use Austral\SecurityBundle\TwoFactor\TwoFactorStorage;

/**
 * The email of a user receives his two-factor codes, his login links and his password resets: who changes it, and how.
 */
final class TwoFactorEmailTest extends AdminWebTestCase
{
  /**
   * {@inheritDoc}
   */
  protected static function adminConfig(): array
  {
    return ['security' => ['two_factor' => true]];
  }

  /**
   * {@inheritDoc}
   */
  protected static function editorRoles(): array
  {
    return ['ROLE_SECURITY', 'ROLE_SECURITY_ADMIN_USERS', 'ROLE_SECURITY_ADMIN_USERS_EDIT'];
  }

  /**
   * testAnAdministratorDoesNotChangeTheEmailThatReceivesTheCodes
   *
   * @return void
   */
  public function testAnAdministratorDoesNotChangeTheEmailThatReceivesTheCodes(): void
  {
    $this->enableEmail('admin');
    $this->login('editor');
    $crawler = $this->client->request('GET', $this->editUrl('admin'));
    self::assertResponseIsSuccessful();
    self::assertCount(1, $crawler->filter('input[name="form[email]"][disabled]'));

    $values = $crawler->filter('form[name="form"]')->form(['form[firstname]' => 'Jane'])->getPhpValues();
    $values['form']['email'] = 'other@austral.dev';
    $this->client->request('POST', $this->editUrl('admin'), $values);
    self::assertResponseRedirects();
    $this->doctrine()->clear();
    self::assertSame('admin@austral.dev', $this->findUser('admin')->getEmail());
    self::assertSame('Jane', $this->findUser('admin')->getFirstname(), 'The other fields are saved.');
  }

  /**
   * testRootChangesTheEmailThatReceivesTheCodes
   *
   * @return void
   */
  public function testRootChangesTheEmailThatReceivesTheCodes(): void
  {
    $this->enableEmail('admin');
    $this->login('root');
    $this->client->submit($this->client->request('GET', $this->editUrl('admin'))->filter('form[name="form"]')->form(['form[email]' => 'other@austral.dev']));

    self::assertResponseRedirects();
    $this->doctrine()->clear();
    self::assertSame('other@austral.dev', $this->findUser('admin')->getEmail());
  }

  /**
   * testAnAdministratorChangesTheEmailOfAUserWithoutCodesByEmail
   *
   * @return void
   */
  public function testAnAdministratorChangesTheEmailOfAUserWithoutCodesByEmail(): void
  {
    $this->login('editor');
    $this->client->submit($this->client->request('GET', $this->editUrl('admin'))->filter('form[name="form"]')->form(['form[email]' => 'not an email']));
    self::assertResponseStatusCodeSame(422);

    $this->client->submit($this->client->request('GET', $this->editUrl('admin'))->filter('form[name="form"]')->form(['form[email]' => 'other@austral.dev']));
    self::assertResponseRedirects();
    $this->doctrine()->clear();
    self::assertSame('other@austral.dev', $this->findUser('admin')->getEmail());
  }

  /**
   * testHisOwnLoginIsChangedInHisAccountOnly
   *
   * @return void
   */
  public function testHisOwnLoginIsChangedInHisAccountOnly(): void
  {
    $this->login('editor');
    $crawler = $this->client->request('GET', $this->editUrl('editor'));
    self::assertResponseIsSuccessful();
    self::assertCount(0, $crawler->filter('[name="form[email]"], [name="form[username]"], [name^="form[plainPassword]"]'));

    $values = $crawler->filter('form[name="form"]')->form()->getPhpValues();
    $values['form']['username'] = 'other';
    $values['form']['email'] = 'other@austral.dev';
    $values['form']['plainPassword'] = ['first' => 'NewSecret1', 'second' => 'NewSecret1'];
    $this->client->request('POST', $this->editUrl('editor'), $values);
    $this->doctrine()->clear();
    $editor = $this->findUser('editor');
    self::assertSame('editor@austral.dev', $editor->getEmail());
    self::assertSame('secret', $editor->getPassword());
  }

  /**
   * testHisOwnEmailNeedsHisCurrentPassword
   *
   * @return void
   */
  public function testHisOwnEmailNeedsHisCurrentPassword(): void
  {
    $this->login('admin');
    $this->client->submit($this->client->request('GET', '/austral-admin/me')->filter('form[name="form"]')->form(['form[firstname]' => 'Jane']));
    self::assertResponseRedirects();
    $this->doctrine()->clear();
    self::assertSame('Jane', $this->findUser('admin')->getFirstname(), 'Not for his name.');

    foreach (['' => 422, 'wrong' => 422, 'secret' => 302] as $password => $status)
    {
      $this->client->submit($this->client->request('GET', '/austral-admin/me')->filter('form[name="form"]')->form(['form[email]' => 'other@austral.dev', 'form[currentPassword]' => $password]));
      self::assertResponseStatusCodeSame($status);
      $this->doctrine()->clear();
      self::assertSame(302 === $status ? 'other@austral.dev' : 'admin@austral.dev', $this->findUser('admin')->getEmail());
    }
  }

  /**
   * editUrl
   *
   * @param string $username
   *
   * @return string
   */
  private function editUrl(string $username): string
  {
    return "/austral-admin/security/admin-users/{$this->findUser($username)->getId()}/edit";
  }

  /**
   * enableEmail
   *
   * @param string $username
   *
   * @return void
   */
  private function enableEmail(string $username): void
  {
    $users = static::getContainer()->get('austral.entity_manager.user');
    self::assertInstanceOf(UserEntityManagerInterface::class, $users);
    new TwoFactorStorage($users)->enable($this->findUser($username), TwoFactorManager::METHOD_EMAIL, null, [], new \DateTimeImmutable());
  }
}
