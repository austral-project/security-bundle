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

namespace Austral\SecurityBundle\Tests\LoginLink;

use Austral\SecurityBundle\Event\LoginLinkRequestedEvent;
use Austral\SecurityBundle\Event\SecurityEvents;
use Austral\SecurityBundle\LoginLink\LoginLinkRequester;
use Austral\SecurityBundle\Tests\Fixtures\FakeLoginLinkHandler;
use Austral\SecurityBundle\Tests\Fixtures\SecurityKit;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\DependencyInjection\ServiceLocator;
use Symfony\Component\HttpFoundation\Request;

final class LoginLinkRequesterTest extends TestCase
{
  private SecurityKit $kit;
  private FakeLoginLinkHandler $handler;
  private LoginLinkRequester $requester;

  /** @var list<LoginLinkRequestedEvent> */
  private array $requested = [];

  protected function setUp(): void
  {
    $this->kit = new SecurityKit();
    $this->handler = new FakeLoginLinkHandler();
    $this->kit->dispatcher->addListener(SecurityEvents::LOGIN_LINK_REQUESTED, function (LoginLinkRequestedEvent $event): void {
      $this->requested[] = $event;
    });
    $this->requester = new LoginLinkRequester($this->kit->users, $this->kit->dispatcher, new ServiceLocator([
      'austral_admin' => fn (): FakeLoginLinkHandler => $this->handler,
    ]));
  }

  public function testALinkIsSentToTheUser(): void
  {
    $user = $this->kit->user('jane@austral.dev', 'secret', 'jane');
    $request = Request::create('https://austral.dev/admin/login');

    self::assertTrue($this->requester->isEnabled('austral_admin'));
    $this->requester->request('austral_admin', ' jane@austral.dev ', $request);

    self::assertSame([['user' => $user, 'request' => $request]], $this->handler->created);
    self::assertCount(1, $this->requested);
    self::assertSame($user, $this->requested[0]->getUser());
    self::assertSame("https://austral.dev/admin/login-link?user={$user->getId()}", $this->requested[0]->getUrl());
    self::assertEquals(new \DateTimeImmutable('2026-11-25 10:10:00'), $this->requested[0]->getExpiresAt());
  }

  public function testNothingForAnUnknownOrDisabledUser(): void
  {
    $this->kit->user('jane@austral.dev')->setIsActive(false);
    $this->kit->users->flush();

    $this->requester->request('austral_admin', 'jane@austral.dev');
    $this->requester->request('austral_admin', 'john@austral.dev');

    self::assertSame([], $this->handler->created);
    self::assertSame([], $this->requested);
  }

  public function testTheFirewallHasNoLoginLink(): void
  {
    self::assertFalse($this->requester->isEnabled('main'));

    $this->expectException(\LogicException::class);
    $this->expectExceptionMessage('add "login_link" to the firewall "main"');
    $this->requester->request('main', 'jane@austral.dev');
  }

  public function testNoFirewallWithALoginLink(): void
  {
    $requester = new LoginLinkRequester($this->kit->users, $this->kit->dispatcher, new ServiceLocator([]));

    self::assertFalse($requester->isEnabled('austral_admin'));
  }

  /**
   * testOneLinkByInterval
   *
   * @return void
   */
  public function testOneLinkByInterval(): void
  {
    $this->kit->user('jane@austral.dev', 'secret', 'jane');
    $this->kit->user('john@austral.dev');
    $clock = new MockClock('2026-12-24 10:00:00');
    $handlers = new ServiceLocator([
      'austral_admin' => fn (): FakeLoginLinkHandler => $this->handler,
      'main' => fn (): FakeLoginLinkHandler => $this->handler,
    ]);
    $requester = new LoginLinkRequester($this->kit->users, $this->kit->dispatcher, $handlers, new ArrayAdapter(clock: $clock), 60, $clock);

    $requester->request('austral_admin', 'jane@austral.dev');
    $clock->sleep(59);
    $requester->request('austral_admin', 'jane@austral.dev');
    $requester->request('main', 'jane');
    self::assertCount(1, $this->requested, 'One link by user, whatever the login and the firewall.');

    $requester->request('austral_admin', 'john@austral.dev');
    self::assertCount(2, $this->requested, 'Another user is not limited.');

    $clock->sleep(1);
    $requester->request('austral_admin', 'jane@austral.dev');
    self::assertCount(3, $this->requested);
  }

  /**
   * testNoInterval
   *
   * @return void
   */
  public function testNoInterval(): void
  {
    $this->kit->user('jane@austral.dev');
    $requester = new LoginLinkRequester($this->kit->users, $this->kit->dispatcher, new ServiceLocator(['main' => fn (): FakeLoginLinkHandler => $this->handler]), new ArrayAdapter(), 0);

    $requester->request('main', 'jane@austral.dev');
    $requester->request('main', 'jane@austral.dev');
    self::assertCount(2, $this->requested);
  }
}
