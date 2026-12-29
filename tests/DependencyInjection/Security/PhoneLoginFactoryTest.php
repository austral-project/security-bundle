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

namespace Austral\SecurityBundle\Tests\DependencyInjection\Security;

use Austral\SecurityBundle\DependencyInjection\Security\PasskeyFactory;
use Austral\SecurityBundle\DependencyInjection\Security\PhoneLoginFactory;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\Builder\ArrayNodeDefinition;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;

/**
 * The options of "passkey_phone" in a firewall; its logins are in PasskeyLoginTest.
 */
final class PhoneLoginFactoryTest extends TestCase
{
  /**
   * testTheOptionsAreThoseOfAPasskey
   *
   * @return void
   */
  public function testTheOptionsAreThoseOfAPasskey(): void
  {
    self::assertSame('passkey_phone', new PhoneLoginFactory()->getKey());
    self::assertSame(new PasskeyFactory()->getPriority(), new PhoneLoginFactory()->getPriority());

    $options = $this->options(new PhoneLoginFactory());
    $passkey = $this->options(new PasskeyFactory());
    self::assertSame(['/login/phone/check', '/login'], [$options['check_path'], $options['login_path']]);
    self::assertSame(array_diff_key($passkey, ['check_path' => '']), array_diff_key($options, ['check_path' => '']));
  }

  /**
   * testEachFirewallHasItsAuthenticator
   *
   * @return void
   */
  public function testEachFirewallHasItsAuthenticator(): void
  {
    $container = new ContainerBuilder();
    $ids = [];
    foreach (['main' => 'users', 'other' => 'customers'] as $firewall => $provider)
    {
      $config = $this->options(new PhoneLoginFactory(), ['check_path' => "app_{$firewall}"]);
      $ids[] = $id = new PhoneLoginFactory()->createAuthenticator($container, $firewall, $config, $provider);
      $arguments = $container->getDefinition($id)->getArguments();
      self::assertSame("app_{$firewall}", $arguments['$checkPath']);
      self::assertEquals(new Reference($provider), $arguments['$userProvider']);
      foreach (['$successHandler', '$failureHandler'] as $handler)
      {
        self::assertInstanceOf(Reference::class, $arguments[$handler]);
        self::assertTrue($container->hasDefinition((string) $arguments[$handler]));
      }
    }
    self::assertSame([PhoneLoginFactory::AUTHENTICATOR.'main', PhoneLoginFactory::AUTHENTICATOR.'other'], $ids);
  }

  /**
   * options
   *
   * @param PasskeyFactory|PhoneLoginFactory $factory
   * @param array<string, mixed>             $config  Of the firewall
   *
   * @return array<string, mixed>
   */
  private function options(PasskeyFactory|PhoneLoginFactory $factory, array $config = []): array
  {
    $node = new ArrayNodeDefinition($factory->getKey());
    $factory->addConfiguration($node);

    return new Processor()->process($node->getNode(true), [$config]);
  }
}
