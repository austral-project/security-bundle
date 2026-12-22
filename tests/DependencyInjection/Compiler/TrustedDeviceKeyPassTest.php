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

namespace Austral\SecurityBundle\Tests\DependencyInjection\Compiler;

use Austral\SecurityBundle\AustralSecurityBundle;
use Austral\SecurityBundle\DependencyInjection\Compiler\TrustedDeviceKeyPass;
use Austral\SecurityBundle\TwoFactor\TrustedDeviceKeyFactory;
use Lcobucci\JWT\Signer\Key\InMemory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\DependencyInjection\ContainerBuilder;

final class TrustedDeviceKeyPassTest extends TestCase
{
  private const string KEY = 'scheb_two_factor.trusted_jwt_encoder.configuration.key';

  /**
   * testTheKeyIsMadeFromTheSecretOfTheApplication
   *
   * @return void
   */
  public function testTheKeyIsMadeFromTheSecretOfTheApplication(): void
  {
    $key = $this->key('short');

    self::assertSame(32, \strlen($key), 'Long enough to sign, whatever the secret.');
    self::assertSame($key, $this->key('short'));
    self::assertNotSame($key, $this->key('other'));
    self::assertStringNotContainsString('short', $key);
  }

  /**
   * testTheKeyOfTheApplicationIsKept
   *
   * @return void
   */
  public function testTheKeyOfTheApplicationIsKept(): void
  {
    $container = $this->container('own-key-of-the-application-of-32-bytes');
    new TrustedDeviceKeyPass()->process($container);

    self::assertSame([InMemory::class, 'plainText'], $container->getDefinition(self::KEY)->getFactory());
  }

  /**
   * testNothingWithoutTrustedDevices
   *
   * @return void
   */
  public function testNothingWithoutTrustedDevices(): void
  {
    $container = new ContainerBuilder();
    new TrustedDeviceKeyPass()->process($container);

    self::assertFalse($container->hasDefinition(self::KEY));
  }

  /**
   * missingSecrets
   *
   * @return iterable<string, array{string|null}>
   */
  public static function missingSecrets(): iterable
  {
    yield 'null' => [null];
    yield 'empty' => [''];
  }

  /**
   * testAMissingSecretIsRefused
   *
   * @param string|null $secret
   *
   * @return void
   */
  #[DataProvider('missingSecrets')]
  public function testAMissingSecretIsRefused(?string $secret): void
  {
    $this->expectException(\LogicException::class);
    $this->expectExceptionMessage('APP_SECRET');
    TrustedDeviceKeyFactory::create($secret);
  }

  /**
   * testTheBundleRegistersThePass
   *
   * @return void
   */
  public function testTheBundleRegistersThePass(): void
  {
    $container = new ContainerBuilder();
    new AustralSecurityBundle()->build($container);

    $passes = array_filter($container->getCompilerPassConfig()->getPasses(), static fn (object $pass): bool => $pass instanceof TrustedDeviceKeyPass);
    self::assertCount(1, $passes);
  }

  /**
   * key
   *
   * @param string $secret
   *
   * @return string
   */
  private function key(string $secret): string
  {
    $container = $this->container('%kernel.secret%');
    $container->setParameter('kernel.secret', $secret);
    new TrustedDeviceKeyPass()->process($container);
    $key = $container->get(self::KEY);
    self::assertInstanceOf(InMemory::class, $key);

    return $key->contents();
  }

  /**
   * container
   *
   * @param string $argument
   *
   * @return ContainerBuilder
   */
  private function container(string $argument): ContainerBuilder
  {
    $container = new ContainerBuilder();
    $container->register(self::KEY, InMemory::class)->setFactory([InMemory::class, 'plainText'])->setArguments([$argument])->setPublic(true);

    return $container;
  }
}
