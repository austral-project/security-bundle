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

namespace Austral\SecurityBundle\DependencyInjection;

use Austral\SecurityBundle\Passkey\PasskeyChallenges;
use Austral\SecurityBundle\TwoFactor\TwoFactorManager;
use Symfony\Component\Config\Definition\Builder\TreeBuilder;
use Symfony\Component\Config\Definition\ConfigurationInterface;

/**
 * Austral Security Configuration.
 *
 * austral_security:
 *   entities:        classes of the application (user, role, group, object_right, passkey)
 *   password_reset:  lifetime of a reset link and interval between two requests, in seconds
 *   two_factor:      two-factor authentication, with SchebTwoFactorBundle and "two_factor" in the firewall
 *   passkey:         login with a passkey, with the entity Passkey and "passkey" in the firewall; phone: login of a computer
 *                    with the passkey of a phone, with "passkey_phone" in the firewall
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
class Configuration implements ConfigurationInterface
{
  /**
   * @return TreeBuilder
   */
  public function getConfigTreeBuilder(): TreeBuilder
  {
    $treeBuilder = new TreeBuilder('austral_security');
    $treeBuilder->getRootNode()
      ->addDefaultsIfNotSet()
      ->children()
        ->arrayNode('entities')
          ->addDefaultsIfNotSet()
          ->children()
            ->scalarNode('user')->cannotBeEmpty()->defaultValue('App\Entity\Austral\SecurityBundle\User')->end()
            ->scalarNode('role')->cannotBeEmpty()->defaultValue('App\Entity\Austral\SecurityBundle\Role')->end()
            ->scalarNode('group')->cannotBeEmpty()->defaultValue('App\Entity\Austral\SecurityBundle\Group')->end()
            ->scalarNode('object_right')->cannotBeEmpty()->defaultValue('App\Entity\Austral\SecurityBundle\ObjectRight')->info('Needed only by the admin modules with the object rights')->end()
            ->scalarNode('passkey')->cannotBeEmpty()->defaultValue('App\Entity\Austral\SecurityBundle\Passkey')->info('Needed only by the firewalls with "passkey"')->end()
          ->end()
        ->end()
        ->arrayNode('password_reset')
          ->addDefaultsIfNotSet()
          ->children()
            ->integerNode('lifetime')->min(60)->defaultValue(3600)->info('Seconds a password reset link is valid')->end()
            ->integerNode('request_interval')->min(0)->defaultValue(60)->info('Seconds before a new link can be requested')->end()
          ->end()
        ->end()
        ->arrayNode('two_factor')
          ->addDefaultsIfNotSet()
          ->children()
            ->arrayNode('methods')
              ->info('Methods a user can enable, one at a time')
              ->performNoDeepMerging()
              ->enumPrototype()->values(TwoFactorManager::METHODS)->end()
              ->defaultValue(TwoFactorManager::METHODS)
              ->requiresAtLeastOneElement()
            ->end()
            ->scalarNode('issuer')->cannotBeEmpty()->defaultValue('Austral')->info('Name of the account in the authenticator application')->end()
            ->scalarNode('encryption_key')->defaultNull()->info('32 random bytes in base64, from the environment (openssl rand -base64 32)')->end()
            ->arrayNode('required_roles')
              ->info('The users with one of these roles must enable a method (role hierarchy included)')
              ->performNoDeepMerging()
              ->scalarPrototype()->end()
              ->defaultValue([])
            ->end()
            ->integerNode('recovery_codes')->min(1)->max(50)->defaultValue(10)->info('Number of recovery codes, each one used once')->end()
            ->arrayNode('email_code')
              ->addDefaultsIfNotSet()
              ->validate()
                ->ifTrue(static fn (array $config): bool => $config['interval'] >= $config['lifetime'])
                ->thenInvalid('The interval between two codes must be shorter than their lifetime.')
              ->end()
              ->children()
                ->integerNode('lifetime')->min(60)->defaultValue(600)->info('Seconds a code sent by email is valid')->end()
                ->integerNode('interval')->min(0)->defaultValue(60)->info('Seconds before a new code can be sent')->end()
              ->end()
            ->end()
            ->arrayNode('attempts')
              ->addDefaultsIfNotSet()
              ->children()
                ->integerNode('limit')->min(1)->defaultValue(5)->info('Codes a user can give in the interval, all his sessions together')->end()
                ->integerNode('interval')->min(60)->defaultValue(900)->info('Seconds')->end()
              ->end()
            ->end()
          ->end()
        ->end()
        ->arrayNode('passkey')
          ->addDefaultsIfNotSet()
          ->children()
            ->scalarNode('relying_party_id')->defaultNull()->info('Domain of the passkeys: the host of the page by default, a parent domain to share them between its subdomains')->end()
            ->scalarNode('relying_party_name')->cannotBeEmpty()->defaultValue('Austral')->info('Name of the site, shown by some browsers')->end()
            ->arrayNode('phone')
              ->addDefaultsIfNotSet()
              ->children()
                ->integerNode('lifetime')->min(60)->max(PasskeyChallenges::LIFETIME)->defaultValue(120)->info('Seconds to answer with the phone, or for each step of a passkey added on it')->end()
                ->booleanNode('unlock_network')->defaultTrue()->info('The user can accept a phone that is not on the network of the computer, false to always refuse it')->end()
              ->end()
            ->end()
          ->end()
        ->end()
      ->end();

    return $treeBuilder;
  }
}
