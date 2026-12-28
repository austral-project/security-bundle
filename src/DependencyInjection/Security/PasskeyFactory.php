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

use Austral\SecurityBundle\Security\PasskeyAuthenticator;
use Symfony\Bundle\SecurityBundle\DependencyInjection\Security\Factory\AbstractFactory;
use Symfony\Component\DependencyInjection\ChildDefinition;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;

/**
 * Austral Passkey Factory.
 *
 * The authenticator "passkey" of a firewall in security.yaml: check_path, login_path, default_target_path, use_referer,
 * success_handler, failure_handler... as form_login.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class PasskeyFactory extends AbstractFactory
{
  /**
   * Prefix of the service of the authenticator, followed by the name of the firewall.
   */
  public const string AUTHENTICATOR = 'security.authenticator.passkey.';

  /**
   * The one of form_login.
   */
  private const int PRIORITY = -30;

  /**
   * PasskeyFactory constructor
   */
  public function __construct()
  {
    $this->options = ['check_path' => '/login/passkey', 'login_path' => '/login'];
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
    return 'passkey';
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
    $container->setDefinition($id, new ChildDefinition(PasskeyAuthenticator::class))
      ->setArgument('$userProvider', new Reference($userProviderId))
      ->setArgument('$successHandler', new Reference($this->createAuthenticationSuccessHandler($container, $firewallName, $config)))
      ->setArgument('$failureHandler', new Reference($this->createAuthenticationFailureHandler($container, $firewallName, $config)))
      ->setArgument('$checkPath', $config['check_path']);

    return $id;
  }
}
