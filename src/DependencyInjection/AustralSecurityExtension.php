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

use Austral\AdminBundle\DependencyInjection\AdminModulesPrepender;
use Austral\SecurityBundle\Bridge\Admin\ObjectRight\ObjectRightRemovalListener;
use Austral\SecurityBundle\Entity\Interfaces\GroupInterface;
use Austral\SecurityBundle\Entity\Interfaces\ObjectRightInterface;
use Austral\SecurityBundle\Entity\Interfaces\PasskeyInterface;
use Austral\SecurityBundle\Entity\Interfaces\RoleInterface;
use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\Passkey\PasskeyManager;
use Austral\SecurityBundle\Passkey\PhoneLoginManager;
use Austral\SecurityBundle\Passkey\PhoneRegistrationManager;
use Austral\SecurityBundle\Security\RecoveryCodeManager;
use Austral\SecurityBundle\TwoFactor\TwoFactorCipher;
use Austral\SecurityBundle\TwoFactor\TwoFactorManager;
use Symfony\Component\Config\FileLocator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Extension\Extension;
use Symfony\Component\DependencyInjection\Extension\PrependExtensionInterface;
use Symfony\Component\DependencyInjection\Loader\YamlFileLoader;

/**
 * Austral Security Extension.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
class AustralSecurityExtension extends Extension implements PrependExtensionInterface
{
  /**
   * Seconds a trusted device does not ask for a code (30 days), changed with scheb_two_factor.trusted_device.lifetime.
   */
  private const int TRUSTED_DEVICE_LIFETIME = 2592000;

  /**
   * The interfaces of the associations are resolved to the classes of the application; the recovery codes and the
   * trusted devices of scheb/2fa-bundle are enabled (the application can change them in scheb_two_factor).
   *
   * @param ContainerBuilder $container
   *
   * @return void
   */
  public function prepend(ContainerBuilder $container): void
  {
    // Bridge: the modules of the users, groups and roles in admin-bundle, when it is enabled.
    if (class_exists(AdminModulesPrepender::class))
    {
      AdminModulesPrepender::prepend($container, __DIR__.'/../Bridge/Admin/austral_admin.yaml');
    }
    if ($container->hasExtension('scheb_two_factor'))
    {
      $container->prependExtensionConfig('scheb_two_factor', [
        'backup_codes' => ['enabled' => true, 'manager' => RecoveryCodeManager::class],
        'trusted_device' => ['enabled' => true, 'lifetime' => self::TRUSTED_DEVICE_LIFETIME],
      ]);
    }
    if (!$container->hasExtension('doctrine'))
    {
      return;
    }
    $config = $this->processConfiguration(new Configuration(), $container->getExtensionConfig($this->getAlias()));
    $entities = [
      UserInterface::class => $config['entities']['user'],
      RoleInterface::class => $config['entities']['role'],
      GroupInterface::class => $config['entities']['group'],
    ];
    // Optional entities (load())
    if (null !== $container->getReflectionClass($config['entities']['object_right'], false))
    {
      $entities[ObjectRightInterface::class] = $config['entities']['object_right'];
    }
    if (null !== $container->getReflectionClass($config['entities']['passkey'], false))
    {
      $entities[PasskeyInterface::class] = $config['entities']['passkey'];
    }
    $container->prependExtensionConfig('doctrine', ['orm' => ['resolve_target_entities' => $entities]]);
  }

  /**
   * @param array<array-key, mixed> $configs
   * @param ContainerBuilder        $container
   *
   * @return void
   */
  public function load(array $configs, ContainerBuilder $container): void
  {
    $config = $this->processConfiguration(new Configuration(), $configs);
    $container->setParameter('austral.entity.user.class', $config['entities']['user']);
    $container->setParameter('austral.entity.role.class', $config['entities']['role']);
    $container->setParameter('austral.entity.group.class', $config['entities']['group']);
    $container->setParameter('austral.entity.object_right.class', $config['entities']['object_right']);
    $container->setParameter('austral.entity.passkey.class', $config['entities']['passkey']);
    $container->setParameter('austral_security.password_reset.lifetime', $config['password_reset']['lifetime']);
    $container->setParameter('austral_security.password_reset.request_interval', $config['password_reset']['request_interval']);

    $loader = new YamlFileLoader($container, new FileLocator(\dirname(__DIR__, 2).'/config'));
    $loader->load('services.yaml');
    $loader->load('austral_entity_file.yaml');
    if ($this->isBundleEnabled($container, 'SchebTwoFactorBundle'))
    {
      $loader->load('two_factor.yaml');
      $container->getDefinition(TwoFactorCipher::class)->setArgument('$encryptionKey', $config['two_factor']['encryption_key']);
      $container->getDefinition(TwoFactorManager::class)
        ->setArgument('$methods', array_values(array_unique($config['two_factor']['methods'])))
        ->setArgument('$issuer', $config['two_factor']['issuer'])
        ->setArgument('$requiredRoles', array_values(array_unique($config['two_factor']['required_roles'])))
        ->setArgument('$recoveryCodes', $config['two_factor']['recovery_codes'])
        ->setArgument('$emailCodeLifetime', $config['two_factor']['email_code']['lifetime'])
        ->setArgument('$emailCodeInterval', $config['two_factor']['email_code']['interval'])
        ->setArgument('$attemptsLimit', $config['two_factor']['attempts']['limit'])
        ->setArgument('$attemptsInterval', $config['two_factor']['attempts']['interval']);
    }
    else
    {
      // Its environment variables (encryption_key of the recipe) count as used: Symfony refuses the ones no service reads
      $container->resolveEnvPlaceholders($config['two_factor']);
    }
    // The entity of the passkeys is optional too (PasskeyPass checks it when a firewall has "passkey")
    if (null !== $container->getReflectionClass($config['entities']['passkey'], false))
    {
      $loader->load('passkey.yaml');
      $container->getDefinition(PasskeyManager::class)
        ->setArgument('$relyingPartyId', $config['passkey']['relying_party_id'])
        ->setArgument('$relyingPartyName', $config['passkey']['relying_party_name']);
      foreach ([PhoneLoginManager::class, PhoneRegistrationManager::class] as $manager)
      {
        $container->getDefinition($manager)
          ->setArgument('$lifetime', $config['passkey']['phone']['lifetime'])
          ->setArgument('$unlockNetwork', $config['passkey']['phone']['unlock_network']);
      }
    }
    else
    {
      $container->resolveEnvPlaceholders($config['passkey']);
    }
    // The entity of the object rights is optional: an application that does not use them has neither the class nor the
    // table (ObjectRightPass checks it when a module enables them, and removes the rule and the form listener otherwise)
    $objectRight = null !== $container->getReflectionClass($config['entities']['object_right'], false);
    if ($objectRight)
    {
      $loader->load('object_right.yaml');
    }
    if ($this->isBundleEnabled($container, 'AustralAdminBundle'))
    {
      $loader->load('bridge/admin.yaml');
      $loader->load('bridge/admin_object_right.yaml');
      if (!$objectRight)
      {
        $container->removeDefinition(ObjectRightRemovalListener::class);
      }
    }
  }

  /**
   * @param ContainerBuilder $container
   * @param string           $name
   *
   * @return bool
   */
  private function isBundleEnabled(ContainerBuilder $container, string $name): bool
  {
    $bundles = $container->hasParameter('kernel.bundles') ? $container->getParameter('kernel.bundles') : [];

    return \is_array($bundles) && isset($bundles[$name]);
  }

  /**
   * @return string
   */
  public function getNamespace(): string
  {
    return 'https://austral.dev/schema/dic/austral_security';
  }
}
