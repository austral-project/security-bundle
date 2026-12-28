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

use Austral\SecurityBundle\Passkey\PasskeyManager;
use Austral\SecurityBundle\Tests\Fixtures\AdminKernel;
use Austral\SecurityBundle\Tests\Fixtures\PasskeyDevice;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\HttpKernel\KernelInterface;

/**
 * The action of the form of a user that removes his passkeys: for a root user only.
 */
final class PasskeyResetActionTest extends AdminWebTestCase
{
  /**
   * austral_admin.security.passkey
   *
   * @var bool
   */
  private static bool $isEnabled = true;

  /**
   * {@inheritDoc}
   *
   * @param array<string, mixed> $options
   */
  protected static function createKernel(array $options = []): KernelInterface
  {
    return new AdminKernel('test', false, ['security' => ['passkey' => self::$isEnabled]], passkey: true);
  }

  /**
   * {@inheritDoc}
   */
  protected static function editorRoles(): array
  {
    return ['ROLE_SECURITY', 'ROLE_SECURITY_ADMIN_USERS', 'ROLE_SECURITY_ADMIN_USERS_EDIT'];
  }

  /**
   * {@inheritDoc}
   */
  protected function tearDown(): void
  {
    self::$isEnabled = true;
    parent::tearDown();
  }

  /**
   * testRootRemovesThePasskeysOfAnotherUser
   *
   * @return void
   */
  public function testRootRemovesThePasskeysOfAnotherUser(): void
  {
    $this->login('root');
    self::assertCount(0, $this->client->request('GET', $this->editUrl('admin'))->filter($this->action('admin')), 'Nothing to remove.');

    $this->addPasskey('admin');
    $this->addPasskey('admin');
    $form = $this->client->request('GET', $this->editUrl('admin'))->filter($this->action('admin'));
    self::assertResponseIsSuccessful();
    self::assertCount(1, $form);

    $this->client->submit($form->form());
    self::assertResponseRedirects();
    $this->doctrine()->clear();
    self::assertFalse($this->passkeys()->hasPasskey($this->findUser('admin')));
    self::assertCount(0, $this->client->request('GET', $this->editUrl('admin'))->filter($this->action('admin')));
  }

  /**
   * hidden
   *
   * @return iterable<string, array{string, string}>
   */
  public static function hidden(): iterable
  {
    yield 'root, for himself' => ['root', 'root'];
    yield 'an editor of the users' => ['editor', 'admin'];
  }

  /**
   * testTheActionIsNotShown
   *
   * @param string $username
   * @param string $target
   *
   * @return void
   */
  #[DataProvider('hidden')]
  public function testTheActionIsNotShown(string $username, string $target): void
  {
    $this->addPasskey($target);
    $this->login($username);

    $crawler = $this->client->request('GET', $this->editUrl($target));
    self::assertResponseIsSuccessful();
    self::assertCount(0, $crawler->filter($this->action($target)));
  }

  /**
   * testTheActionNeedsTheOptionOfTheAdmin
   *
   * @return void
   */
  public function testTheActionNeedsTheOptionOfTheAdmin(): void
  {
    self::$isEnabled = false;
    static::ensureKernelShutdown();
    $this->setUp();
    $this->addPasskey('admin');
    $this->login('root');

    $crawler = $this->client->request('GET', $this->editUrl('admin'));
    self::assertResponseIsSuccessful();
    self::assertCount(0, $crawler->filter($this->action('admin')));
  }

  /**
   * passkeys
   *
   * @return PasskeyManager
   */
  private function passkeys(): PasskeyManager
  {
    $passkeys = static::getContainer()->get('austral.security.passkey');
    self::assertInstanceOf(PasskeyManager::class, $passkeys);

    return $passkeys;
  }

  /**
   * addPasskey
   *
   * @param string $username
   *
   * @return void
   */
  private function addPasskey(string $username): void
  {
    $user = $this->findUser($username);
    $request = Request::create(PasskeyDevice::ORIGIN);
    $request->setSession(new Session(new MockArraySessionStorage()));
    $this->passkeys()->register($user, $request, new PasskeyDevice()->create($this->passkeys()->startRegistration($user, $request)), 'Phone');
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
    return "form[method=\"post\"][action=\"/austral-admin/passkeys/{$this->findUser($username)->getId()}/reset\"]";
  }
}
