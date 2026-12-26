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

namespace Austral\SecurityBundle;

use Austral\SecurityBundle\DependencyInjection\Compiler\LoginLinkHandlerPass;
use Austral\SecurityBundle\DependencyInjection\Compiler\ObjectRightPass;
use Austral\SecurityBundle\DependencyInjection\Compiler\ProfilerTokenStoragePass;
use Austral\SecurityBundle\DependencyInjection\Compiler\TrustedDeviceKeyPass;
use Symfony\Component\DependencyInjection\Compiler\PassConfig;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\HttpKernel\Bundle\Bundle;

/**
 * Austral Security Bundle.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
class AustralSecurityBundle extends Bundle
{
  /**
   * @param ContainerBuilder $container
   *
   * @return void
   */
  public function build(ContainerBuilder $container): void
  {
    parent::build($container);
    $container->addCompilerPass(new LoginLinkHandlerPass());
    $container->addCompilerPass(new TrustedDeviceKeyPass());
    $container->addCompilerPass(new ProfilerTokenStoragePass());
    // After ModuleRegistryPass of admin-bundle: the options of the modules are known
    $container->addCompilerPass(new ObjectRightPass(), PassConfig::TYPE_BEFORE_OPTIMIZATION, ObjectRightPass::PRIORITY);
  }

  /**
   * {@inheritDoc}
   */
  public function getPath(): string
  {
    // Modern structure: config/, templates/, translations/, assets/ and public/ are at the root of the bundle
    return \dirname(__DIR__);
  }
}
