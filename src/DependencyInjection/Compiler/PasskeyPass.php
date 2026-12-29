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

namespace Austral\SecurityBundle\DependencyInjection\Compiler;

use Austral\SecurityBundle\DependencyInjection\Security\PasskeyFactory;
use Austral\SecurityBundle\DependencyInjection\Security\PhoneLoginFactory;
use Austral\SecurityBundle\Security\PasskeyAuthenticator;
use Austral\SecurityBundle\Security\UserChecker;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Exception\InvalidArgumentException;
use Symfony\Component\DependencyInjection\Reference;

/**
 * Austral Passkey Pass.
 *
 * Checks the firewalls with "passkey" or "passkey_phone" in security.yaml: the entity Passkey of the application is needed,
 * and a login with the password must not go around the passkey. These firewalls, and those that share their session (same
 * "context"), need the user checker of this bundle and "remember me" cookies that stop with the version of the user.
 * On the other firewalls nothing is needed: UserChecker gets the list of those whose cookies stop with the version, and
 * refuses the cookies of the others for a user who must log in with his passkey.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class PasskeyPass implements CompilerPassInterface
{
  /**
   * Before RegisterEntryPointPass of SecurityBundle (0), which reads the parent of each authenticator.
   */
  public const int PRIORITY = 16;

  /**
   * Authenticators that log in with a passkey: key of the firewall => prefix of their service.
   */
  private const array AUTHENTICATORS = [
    'passkey' => PasskeyFactory::AUTHENTICATOR,
    'passkey_phone' => PhoneLoginFactory::AUTHENTICATOR,
  ];

  /**
   * User::getTrustedTokenVersion() in remember_me.signature_properties.
   */
  private const string VERSION = 'trustedTokenVersion';

  /**
   * Services of a firewall made by SecurityBundle, followed by its name.
   */
  private const string FIREWALL = 'security.firewall.map.config.';
  private const string MANAGER = 'security.authenticator.manager.';
  private const string REMEMBER_ME = 'security.authenticator.remember_me.';
  private const string REMEMBER_ME_HANDLER = 'security.authenticator.remember_me_handler.';

  /**
   * User checker of a firewall without "user_checker".
   */
  private const string DEFAULT_USER_CHECKER = 'security.user_checker';

  /**
   * process
   *
   * @param ContainerBuilder $container
   *
   * @return void
   */
  public function process(ContainerBuilder $container): void
  {
    $firewalls = $container->hasParameter('security.firewalls') ? $container->getParameter('security.firewalls') : [];
    $firewalls = array_values(array_filter(\is_array($firewalls) ? $firewalls : [], \is_string(...)));
    foreach ($firewalls as $firewall)
    {
      $key = array_find_key(self::AUTHENTICATORS, static fn (string $authenticator): bool => $container->hasDefinition($authenticator.$firewall));
      if (null !== $key)
      {
        $this->checkEntity($container, $firewall, $key);
        $this->checkFirewall($container, $firewall, $firewall, $key);
        foreach ($this->sharedFirewalls($container, $firewall, $firewalls) as $shared)
        {
          $this->checkFirewall($container, $shared, $firewall, $key);
        }
      }
    }
    if ($container->hasDefinition(UserChecker::class))
    {
      $container->getDefinition(UserChecker::class)
        ->setArgument('$versionedFirewalls', array_values(array_filter($firewalls, fn (string $firewall): bool => \in_array(self::VERSION, $this->signatureProperties($container, $firewall) ?? [], true))));
    }
  }

  /**
   * checkEntity
   *
   * @param ContainerBuilder $container
   * @param string           $firewall
   * @param string           $key       Its authenticator: passkey or passkey_phone
   *
   * @return void
   *
   * @throws InvalidArgumentException when the application has not the entity
   */
  private function checkEntity(ContainerBuilder $container, string $firewall, string $key): void
  {
    if (!$container->hasDefinition(PasskeyAuthenticator::class))
    {
      $class = $container->getParameter('austral.entity.passkey.class');

      throw new InvalidArgumentException(\sprintf('The firewall "%1$s" has "%2$s" and the class "%3$s" does not exist: create this entity (copy src/Skeleton/Entity/Passkey.php of austral/security-bundle) and its table, give its class in "austral_security.entities.passkey", or remove "%2$s" from the firewall.', $firewall, $key, \is_string($class) ? $class : ''));
    }
  }

  /**
   * checkFirewall
   *
   * @param ContainerBuilder $container
   * @param string           $firewall
   * @param string           $passkeyFirewall The same one, or the firewall with a passkey that shares its session
   * @param string           $key             Authenticator of the firewall with a passkey: passkey or passkey_phone
   *
   * @return void
   *
   * @throws InvalidArgumentException when a login of the firewall can go around the passkey
   */
  private function checkFirewall(ContainerBuilder $container, string $firewall, string $passkeyFirewall, string $key): void
  {
    $reason = $firewall === $passkeyFirewall
      ? \sprintf('The firewall "%s" has "%s"', $firewall, $key)
      : \sprintf('The firewall "%s" shares the context of the firewall "%s", which has "%s"', $firewall, $passkeyFirewall, $key);
    $authenticators = $this->authenticators($container, $firewall);
    $isLogin = [] !== array_diff($authenticators, [self::REMEMBER_ME.$firewall]);
    if ($isLogin && self::DEFAULT_USER_CHECKER === ($this->arguments($container, self::FIREWALL.$firewall)['index_1'] ?? self::DEFAULT_USER_CHECKER))
    {
      throw new InvalidArgumentException(\sprintf('%s: add "user_checker: austral.security.user_checker" to it, otherwise a user who must log in with his passkey can still use his password, and a disabled user can log in.', $reason));
    }
    if (!\in_array(self::REMEMBER_ME.$firewall, $authenticators, true))
    {
      return;
    }
    $properties = $this->signatureProperties($container, $firewall);
    if (null === $properties)
    {
      throw new InvalidArgumentException(\sprintf('%s, and its "remember_me" has a "service" of the application or is not known: nothing says that its cookies stop when a passkey is added or removed. Use "signature_properties" (with or without "token_provider"), with "%s".', $reason, self::VERSION));
    }
    if (!\in_array(self::VERSION, $properties, true))
    {
      throw new InvalidArgumentException(\sprintf('%s: add "%s" to its "remember_me.signature_properties" ([ password, isActive, %2$s ]), otherwise the cookies given before a passkey is added or removed still open the account.', $reason, self::VERSION));
    }
  }

  /**
   * sharedFirewalls
   *
   * @param ContainerBuilder $container
   * @param string           $firewall
   * @param list<string>     $firewalls
   *
   * @return list<string> The other firewalls with the same session
   */
  private function sharedFirewalls(ContainerBuilder $container, string $firewall, array $firewalls): array
  {
    $context = $this->context($container, $firewall);

    return array_values(array_filter($firewalls, fn (string $name): bool => null !== $context && $name !== $firewall && $context === $this->context($container, $name)));
  }

  /**
   * context
   *
   * @param ContainerBuilder $container
   * @param string           $firewall
   *
   * @return string|null Null for a firewall without session
   */
  private function context(ContainerBuilder $container, string $firewall): ?string
  {
    $context = $this->arguments($container, self::FIREWALL.$firewall)['index_6'] ?? null;

    return \is_string($context) ? $context : null;
  }

  /**
   * authenticators
   *
   * @param ContainerBuilder $container
   * @param string           $firewall
   *
   * @return list<string> Ids of the services
   */
  private function authenticators(ContainerBuilder $container, string $firewall): array
  {
    $authenticators = $this->arguments($container, self::MANAGER.$firewall)['index_0'] ?? [];

    return array_map(static fn (mixed $authenticator): string => $authenticator instanceof Reference ? (string) $authenticator : '', array_values(\is_array($authenticators) ? $authenticators : []));
  }

  /**
   * signatureProperties
   * Those of "remember_me", with or without "token_provider" (RememberMeFactory of SecurityBundle).
   *
   * @param ContainerBuilder $container
   * @param string           $firewall
   *
   * @return array<array-key, mixed>|null Null without "remember_me", or when it is not known ("service" of the application)
   */
  private function signatureProperties(ContainerBuilder $container, string $firewall): ?array
  {
    $config = $this->arguments($container, self::REMEMBER_ME_HANDLER.$firewall)['index_3'] ?? null;
    $properties = \is_array($config) ? $config['signature_properties'] ?? null : null;

    return \is_array($properties) ? $properties : null;
  }

  /**
   * arguments
   *
   * @param ContainerBuilder $container
   * @param string           $id
   *
   * @return array<array-key, mixed> Those that SecurityBundle gives to the parent service ("index_*"), none without the service
   */
  private function arguments(ContainerBuilder $container, string $id): array
  {
    return $container->hasDefinition($id) ? $container->getDefinition($id)->getArguments() : [];
  }
}
