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

namespace Austral\SecurityBundle\LoginLink;

use Austral\SecurityBundle\EntityManager\Interfaces\UserEntityManagerInterface;
use Austral\SecurityBundle\Event\LoginLinkRequestedEvent;
use Austral\SecurityBundle\Event\SecurityEvents;
use Psr\Container\ContainerInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Http\LoginLink\LoginLinkHandlerInterface;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;

/**
 * Austral Login Link Requester.
 *
 * Creates a login link (login_link of Symfony, signed, with a lifetime and a maximum number of uses set in
 * the firewall) for the active user of a login and dispatches SecurityEvents::LOGIN_LINK_REQUESTED.
 * Nothing happens for an unknown or disabled user. The pages that call request() should limit the requests
 * (rate limiter).
 *
 * The handlers of the firewalls with "login_link" in security.yaml are found by LoginLinkHandlerPass: the
 * page that asks for a link gives its firewall (the admin gives "austral_admin").
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class LoginLinkRequester
{
  /**
   * @param UserEntityManagerInterface $users
   * @param EventDispatcherInterface   $dispatcher
   * @param ContainerInterface         $handlers   Login link handlers by firewall name (LoginLinkHandlerPass)
   */
  public function __construct(
    private readonly UserEntityManagerInterface $users,
    private readonly EventDispatcherInterface $dispatcher,
    private readonly ContainerInterface $handlers,
  ) {
  }

  /**
   * @param string $firewall
   *
   * @return bool False when the firewall has no login_link in security.yaml
   */
  public function isEnabled(string $firewall): bool
  {
    return $this->handlers->has($firewall);
  }

  /**
   * @param string       $firewall Firewall with "login_link" in security.yaml
   * @param string       $login    Email or username
   * @param Request|null $request  Request of the page, for the host of the link
   *
   * @return void
   *
   * @throws \LogicException when the firewall has no login_link
   */
  public function request(string $firewall, string $login, ?Request $request = null): void
  {
    $handler = $this->handlers->has($firewall) ? $this->handlers->get($firewall) : null;
    if (!$handler instanceof LoginLinkHandlerInterface)
    {
      throw new \LogicException(\sprintf('The login link is not enabled: add "login_link" to the firewall "%s" in security.yaml.', $firewall));
    }
    $user = $this->users->retrieveByLogin(trim($login));
    if (null === $user || !$user->getIsActive())
    {
      return;
    }
    $details = $handler->createLoginLink($user, $request);
    $this->dispatcher->dispatch(new LoginLinkRequestedEvent($user, $details->getUrl(), $details->getExpiresAt()), SecurityEvents::LOGIN_LINK_REQUESTED);
  }
}
