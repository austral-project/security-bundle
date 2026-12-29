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

namespace Austral\SecurityBundle\DependencyInjection\Security;

use Austral\SecurityBundle\Security\PhoneLoginAuthenticator;
use Symfony\Bundle\SecurityBundle\DependencyInjection\Security\Factory\AbstractFactory;
use Symfony\Component\DependencyInjection\ChildDefinition;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;

/**
 * Austral Phone Login Factory.
 *
 * The authenticator "passkey_phone" of a firewall in security.yaml: a computer logs in with the passkey of a phone. The
 * options are those of "passkey" (PasskeyFactory).
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class PhoneLoginFactory extends AbstractFactory
{
  /**
   * Prefix of the service of the authenticator, followed by the name of the firewall.
   */
  public const string AUTHENTICATOR = 'security.authenticator.passkey_phone.';

  /**
   * The one of form_login.
   */
  private const int PRIORITY = -30;

  /**
   * PhoneLoginFactory constructor
   */
  public function __construct()
  {
    $this->options = ['check_path' => '/login/phone/check', 'login_path' => '/login'];
  }

  /**
   * {@inheritDoc}
   */
  public function getPriority(): int
  {
    return self::PRIORITY;
  }

  /**
   * {@inheritDoc}
   */
  public function getKey(): string
  {
    return 'passkey_phone';
  }

  /**
   * {@inheritDoc}
   *
   * @param array<string, mixed> $config
   */
  public function createAuthenticator(ContainerBuilder $container, string $firewallName, array $config, string $userProviderId): string
  {
    $id = self::AUTHENTICATOR.$firewallName;
    // The parent does not exist without the entity Passkey: PasskeyPass says it
    $container->setDefinition($id, new ChildDefinition(PhoneLoginAuthenticator::class))
      ->setArgument('$userProvider', new Reference($userProviderId))
      ->setArgument('$successHandler', new Reference($this->createAuthenticationSuccessHandler($container, $firewallName, $config)))
      ->setArgument('$failureHandler', new Reference($this->createAuthenticationFailureHandler($container, $firewallName, $config)))
      ->setArgument('$checkPath', $config['check_path']);

    return $id;
  }
}
