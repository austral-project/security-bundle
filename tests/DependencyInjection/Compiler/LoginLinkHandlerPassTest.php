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

namespace Austral\SecurityBundle\Tests\DependencyInjection\Compiler;

use Austral\SecurityBundle\AustralSecurityBundle;
use Austral\SecurityBundle\DependencyInjection\Compiler\LoginLinkHandlerPass;
use Austral\SecurityBundle\LoginLink\LoginLinkRequester;
use Austral\SecurityBundle\Tests\Fixtures\FakeLoginLinkHandler;
use Austral\SecurityBundle\Tests\Fixtures\SecurityKit;
use PHPUnit\Framework\TestCase;
use Symfony\Component\DependencyInjection\Argument\ServiceLocatorArgument;
use Symfony\Component\DependencyInjection\Compiler\PassConfig;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;

final class LoginLinkHandlerPassTest extends TestCase
{
  /**
   * @param list<string> $firewalls Firewalls with "login_link", as SecurityBundle registers them
   */
  private static function container(array $firewalls): ContainerBuilder
  {
    $container = new ContainerBuilder();
    $container->register('event_dispatcher')->setSynthetic(true)->setPublic(true);
    $container->register('users')->setSynthetic(true)->setPublic(true);
    $container->register(LoginLinkRequester::class, LoginLinkRequester::class)
      ->setPublic(true)
      ->setArgument('$users', new Reference('users'))
      ->setArgument('$dispatcher', new Reference('event_dispatcher'))
      ->setArgument('$handlers', new ServiceLocatorArgument([]));
    foreach ($firewalls as $firewall)
    {
      $container->register("security.authenticator.login_link_handler.{$firewall}", FakeLoginLinkHandler::class)
        ->addTag(LoginLinkHandlerPass::TAG, ['firewall' => $firewall]);
    }
    $container->addCompilerPass(new LoginLinkHandlerPass(), PassConfig::TYPE_BEFORE_OPTIMIZATION);
    $container->compile();
    $kit = new SecurityKit();
    $container->set('users', $kit->users);
    $container->set('event_dispatcher', $kit->dispatcher);

    return $container;
  }

  public function testTheHandlersOfTheFirewallsWithALoginLink(): void
  {
    $requester = self::container(['austral_admin', 'main'])->get(LoginLinkRequester::class);

    self::assertInstanceOf(LoginLinkRequester::class, $requester);
    self::assertTrue($requester->isEnabled('austral_admin'));
    self::assertTrue($requester->isEnabled('main'));
    self::assertFalse($requester->isEnabled('api'));
  }

  public function testNoFirewallWithALoginLink(): void
  {
    $requester = self::container([])->get(LoginLinkRequester::class);

    self::assertInstanceOf(LoginLinkRequester::class, $requester);
    self::assertFalse($requester->isEnabled('austral_admin'));
  }

  public function testNothingWithoutTheRequester(): void
  {
    $container = new ContainerBuilder();
    new LoginLinkHandlerPass()->process($container);

    self::assertFalse($container->hasDefinition(LoginLinkRequester::class));
  }

  public function testTheBundleRegistersThePass(): void
  {
    $container = new ContainerBuilder();
    new AustralSecurityBundle()->build($container);

    $passes = array_filter($container->getCompilerPassConfig()->getPasses(), static fn (object $pass): bool => $pass instanceof LoginLinkHandlerPass);
    self::assertCount(1, $passes);
  }
}
