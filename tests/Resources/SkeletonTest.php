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

namespace Austral\SecurityBundle\Tests\Resources;

use Austral\SecurityBundle\Tests\Fixtures\Entity\User;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Scheb\TwoFactorBundle\SchebTwoFactorBundle;
use Symfony\Bundle\SecurityBundle\DependencyInjection\SecurityExtension;
use Symfony\Bundle\SecurityBundle\SecurityBundle;
use Symfony\Component\Config\Definition\ConfigurationInterface;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\PropertyAccess\PropertyAccess;
use Symfony\Component\Yaml\Yaml;

/**
 * The files and the configuration given to the applications are valid.
 */
final class SkeletonTest extends TestCase
{
  private const string RESOURCES = __DIR__.'/../../src';
  private const string SECURITY = __DIR__.'/../../config/squelette/security.yaml';

  /**
   * The security.yaml of the README: the firewall belongs to the application.
   */
  public function testTheSecurityConfigurationOfTheReadme(): void
  {
    $container = new ContainerBuilder();
    $bundle = new SecurityBundle();
    $extension = $bundle->getContainerExtension();
    self::assertInstanceOf(SecurityExtension::class, $extension);
    $container->registerExtension($extension);
    $bundle->build($container);
    $configuration = $extension->getConfiguration([], $container);
    self::assertInstanceOf(ConfigurationInterface::class, $configuration);

    $config = new Processor()->processConfiguration($configuration, [Yaml::parse(<<<'YAML'
      role_hierarchy:
        ROLE_ROOT: [ ROLE_ADMIN_ACCESS, ROLE_USER_ACCESS ]
      password_hashers:
        App\Entity\Austral\SecurityBundle\User: 'auto'
      providers:
        austral_security_user:
          id: austral.security.user_provider
      firewalls:
        main:
          provider: austral_security_user
          user_checker: austral.security.user_checker
          form_login: ~
          login_link:
            check_route: app_login_link_check
            signature_properties: [ id, email, password, isActive ]
            lifetime: 600
            max_uses: 1
            check_post_only: true
      YAML)]);

    self::assertSame('austral.security.user_provider', $config['providers']['austral_security_user']['id']);
    self::assertSame('austral.security.user_checker', $config['firewalls']['main']['user_checker']);
    self::assertSame(600, $config['firewalls']['main']['login_link']['lifetime']);
  }

  /**
   * testTheSecurityConfigurationOfTheSkeleton
   * The security.yaml copied to the application, without SchebTwoFactorBundle.
   *
   * @return void
   */
  public function testTheSecurityConfigurationOfTheSkeleton(): void
  {
    $config = $this->processSecurity((string) file_get_contents(self::SECURITY));

    self::assertArrayNotHasKey('two_factor', $config['firewalls']['austral_admin']);
    $this->assertSignaturesOfTheUser($config['firewalls']['austral_admin']);
  }

  /**
   * testTheTwoFactorAuthenticationOfTheSkeleton
   * With the lines that the comments ask to uncomment.
   *
   * @return void
   */
  public function testTheTwoFactorAuthenticationOfTheSkeleton(): void
  {
    $yaml = (string) file_get_contents(self::SECURITY);
    $yaml = (string) preg_replace('/^( *)# (two_factor:|  \w+: +\S+$|- \{)/m', '$1$2', $yaml);
    $yaml = (string) preg_replace('/(signature_properties: +)\[[^\]]*\] # two-factor: /', '$1', $yaml);
    $config = $this->processSecurity($yaml, true);

    $firewall = $config['firewalls']['austral_admin'];
    self::assertSame('austral_admin_security_two_factor', $firewall['two_factor']['auth_form_path']);
    self::assertSame('austral_admin_security_two_factor_check', $firewall['two_factor']['check_path']);
    self::assertTrue($firewall['two_factor']['enable_csrf']);
    self::assertContains('trustedTokenVersion', $firewall['remember_me']['signature_properties'], 'A change of method forgets the browsers.');
    $this->assertSignaturesOfTheUser($firewall);

    // Only the first matching rule is used
    $rules = array_filter($config['access_control'], static fn (array $rule): bool => 1 === preg_match('{'.str_replace('%austral_admin.path%', '/austral-admin', $rule['path']).'}', '/austral-admin/login/2fa/check'));
    self::assertSame(['IS_AUTHENTICATED_2FA_IN_PROGRESS'], array_values($rules)[0]['roles'] ?? null);
  }

  /**
   * processSecurity
   *
   * @param string $yaml
   * @param bool   $twoFactor With SchebTwoFactorBundle
   *
   * @return array<string, mixed>
   */
  private function processSecurity(string $yaml, bool $twoFactor = false): array
  {
    $container = new ContainerBuilder();
    $bundle = new SecurityBundle();
    $extension = $bundle->getContainerExtension();
    self::assertInstanceOf(SecurityExtension::class, $extension);
    $container->registerExtension($extension);
    $bundle->build($container);
    if ($twoFactor)
    {
      new SchebTwoFactorBundle()->build($container);
    }
    $configuration = $extension->getConfiguration([], $container);
    self::assertInstanceOf(ConfigurationInterface::class, $configuration);
    $config = Yaml::parse($yaml);
    self::assertIsArray($config);

    return new Processor()->processConfiguration($configuration, [$config['security']]);
  }

  /**
   * assertSignaturesOfTheUser
   * A property the user does not have would make every login fail.
   *
   * @param array<string, mixed> $firewall
   *
   * @return void
   */
  private function assertSignaturesOfTheUser(array $firewall): void
  {
    foreach ([...$firewall['remember_me']['signature_properties'], ...$firewall['login_link']['signature_properties']] as $property)
    {
      self::assertTrue(PropertyAccess::createPropertyAccessor()->isReadable(new User(), $property), "The user has no {$property}.");
    }
  }

  /**
   * @return iterable<string, array{string}>
   */
  public static function entities(): iterable
  {
    foreach (['User', 'Role', 'Group'] as $entity)
    {
      yield $entity => [self::RESOURCES."/Skeleton/Entity/{$entity}.php"];
    }
  }

  #[DataProvider('entities')]
  public function testTheEntitiesOfTheApplication(string $file): void
  {
    $code = (string) file_get_contents($file);

    self::assertStringStartsWith('<?php', $code);
    // Throws a \ParseError when the PHP is not valid.
    \PhpToken::tokenize($code, \TOKEN_PARSE);
    self::assertStringContainsString('namespace App\Entity\Austral\SecurityBundle;', $code);
  }
}
