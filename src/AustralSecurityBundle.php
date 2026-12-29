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
use Austral\SecurityBundle\DependencyInjection\Compiler\PasskeyPass;
use Austral\SecurityBundle\DependencyInjection\Compiler\ProfilerTokenStoragePass;
use Austral\SecurityBundle\DependencyInjection\Compiler\TrustedDeviceKeyPass;
use Austral\SecurityBundle\DependencyInjection\Security\PasskeyFactory;
use Austral\SecurityBundle\DependencyInjection\Security\PhoneLoginFactory;
use Symfony\Bundle\SecurityBundle\DependencyInjection\SecurityExtension;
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
    // The authenticators "passkey" and "passkey_phone" of the firewalls in security.yaml
    $security = $container->hasExtension('security') ? $container->getExtension('security') : null;
    if ($security instanceof SecurityExtension)
    {
      $security->addAuthenticatorFactory(new PasskeyFactory());
      $security->addAuthenticatorFactory(new PhoneLoginFactory());
    }
    $container->addCompilerPass(new LoginLinkHandlerPass());
    $container->addCompilerPass(new TrustedDeviceKeyPass());
    $container->addCompilerPass(new ProfilerTokenStoragePass());
    $container->addCompilerPass(new PasskeyPass(), PassConfig::TYPE_BEFORE_OPTIMIZATION, PasskeyPass::PRIORITY);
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
