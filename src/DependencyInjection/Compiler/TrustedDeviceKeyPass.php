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

use Austral\SecurityBundle\TwoFactor\TrustedDeviceKeyFactory;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;

/**
 * Austral Trusted Device Key Pass.
 *
 * scheb/2fa-bundle signs the trusted devices with the secret of the application as it is, and refuses a secret shorter
 * than 32 characters: TrustedDeviceKeyFactory makes the key from it. A key given by the application
 * (scheb_two_factor.trusted_device.key) is not changed.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class TrustedDeviceKeyPass implements CompilerPassInterface
{
  private const string KEY = 'scheb_two_factor.trusted_jwt_encoder.configuration.key';
  private const string SECRET = '%kernel.secret%';

  /**
   * {@inheritDoc}
   */
  public function process(ContainerBuilder $container): void
  {
    if ($container->hasDefinition(self::KEY) && [self::SECRET] === $container->getDefinition(self::KEY)->getArguments())
    {
      $container->getDefinition(self::KEY)->setFactory([TrustedDeviceKeyFactory::class, 'create']);
    }
  }
}
