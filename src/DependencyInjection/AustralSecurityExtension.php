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
use Austral\SecurityBundle\Entity\Interfaces\GroupInterface;
use Austral\SecurityBundle\Entity\Interfaces\RoleInterface;
use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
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
   * The interfaces of the associations are resolved to the classes of the application.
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
    if (!$container->hasExtension('doctrine'))
    {
      return;
    }
    $config = $this->processConfiguration(new Configuration(), $container->getExtensionConfig($this->getAlias()));
    $container->prependExtensionConfig('doctrine', [
      'orm' => [
        'resolve_target_entities' => [
          UserInterface::class => $config['entities']['user'],
          RoleInterface::class => $config['entities']['role'],
          GroupInterface::class => $config['entities']['group'],
        ],
      ],
    ]);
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
    $container->setParameter('austral_security.password_reset.lifetime', $config['password_reset']['lifetime']);
    $container->setParameter('austral_security.password_reset.request_interval', $config['password_reset']['request_interval']);

    $loader = new YamlFileLoader($container, new FileLocator(\dirname(__DIR__, 2).'/config'));
    $loader->load('services.yaml');
    $loader->load('austral_entity_file.yaml');
    if (self::isBundleEnabled($container, 'AustralAdminBundle'))
    {
      $loader->load('bridge/admin.yaml');
    }
  }

  /**
   * @param ContainerBuilder $container
   * @param string           $name
   *
   * @return bool
   */
  private static function isBundleEnabled(ContainerBuilder $container, string $name): bool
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
