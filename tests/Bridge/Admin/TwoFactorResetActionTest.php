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

use Austral\SecurityBundle\TwoFactor\TwoFactorManager;
use OTPHP\TOTP;
use Symfony\Component\Clock\Clock;
use Symfony\Component\Clock\Test\ClockSensitiveTrait;

/**
 * The action of the form of a user that removes his two-factor authentication: for a root user only.
 */
final class TwoFactorResetActionTest extends AdminWebTestCase
{
  use ClockSensitiveTrait;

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
   * testRootRemovesTheTwoFactorAuthenticationOfAnotherUser
   *
   * @return void
   */
  public function testRootRemovesTheTwoFactorAuthenticationOfAnotherUser(): void
  {
    self::mockTime();
    $this->login('root');
    self::assertCount(0, $this->client->request('GET', $this->editUrl('admin'))->filter($this->action('admin')), 'Nothing to remove.');

    $this->enableTotp('admin');
    $form = $this->client->request('GET', $this->editUrl('admin'))->filter($this->action('admin'));
    self::assertResponseIsSuccessful();
    self::assertCount(1, $form);

    $this->client->submit($form->form());
    self::assertResponseRedirects();
    $this->doctrine()->clear();
    self::assertNull($this->findUser('admin')->getTwoFactorMethod());
  }

  /**
   * testRootDoesNotRemoveHisOwn
   *
   * @return void
   */
  public function testRootDoesNotRemoveHisOwn(): void
  {
    self::mockTime();
    $this->enableTotp('root');
    $this->login('root');

    $crawler = $this->client->request('GET', $this->editUrl('root'));
    self::assertResponseIsSuccessful();
    self::assertCount(0, $crawler->filter($this->action('root')));
  }

  /**
   * testTheOtherAdministratorsDoNotSeeTheAction
   *
   * @return void
   */
  public function testTheOtherAdministratorsDoNotSeeTheAction(): void
  {
    self::mockTime();
    $this->enableTotp('admin');
    $this->login('editor');

    $crawler = $this->client->request('GET', $this->editUrl('admin'));
    self::assertResponseIsSuccessful();
    self::assertCount(0, $crawler->filter($this->action('admin')));
  }

  /**
   * testTheFormOfAUserDoesNotGiveTheTwoFactorColumns
   *
   * @return void
   */
  public function testTheFormOfAUserDoesNotGiveTheTwoFactorColumns(): void
  {
    self::mockTime();
    $this->enableTotp('admin');
    $secret = (string) $this->findUser('admin')->getTwoFactorSecret();
    $this->login('root');

    $crawler = $this->client->request('GET', $this->editUrl('admin'));
    self::assertCount(0, $crawler->filter('[name^="form[twoFactor"]'));
    self::assertStringNotContainsString($secret, (string) $this->client->getResponse()->getContent());
    $this->client->request('GET', '/austral-admin/security/admin-users/export.json');
    self::assertResponseIsSuccessful();
    self::assertStringNotContainsStringIgnoringCase('twoFactor', $this->client->getInternalResponse()->getContent());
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
   * action
   *
   * @param string $username
   *
   * @return string
   */
  private function action(string $username): string
  {
    return "form[method=\"post\"][action=\"/austral-admin/two-factor/{$this->findUser($username)->getId()}/reset\"]";
  }

  /**
   * enableTotp
   *
   * @param string $username
   *
   * @return void
   */
  private function enableTotp(string $username): void
  {
    $manager = static::getContainer()->get('austral.security.two_factor');
    self::assertInstanceOf(TwoFactorManager::class, $manager);
    $user = $this->findUser($username);
    $secret = $manager->startTotp($user)->secret;
    self::assertNotSame('', $secret);
    $manager->confirm($user, TwoFactorManager::METHOD_TOTP, TOTP::createFromSecret($secret, Clock::get())->now());
  }
}
