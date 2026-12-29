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

namespace Austral\SecurityBundle\Tests\DependencyInjection;

use Austral\SecurityBundle\DependencyInjection\Configuration;
use Austral\SecurityBundle\Passkey\PasskeyChallenges;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\Config\Definition\Processor;

final class ConfigurationTest extends TestCase
{
  public function testTheDefaults(): void
  {
    self::assertSame([
      'entities' => [
        'user' => 'App\Entity\Austral\SecurityBundle\User',
        'role' => 'App\Entity\Austral\SecurityBundle\Role',
        'group' => 'App\Entity\Austral\SecurityBundle\Group',
        'object_right' => 'App\Entity\Austral\SecurityBundle\ObjectRight',
        'passkey' => 'App\Entity\Austral\SecurityBundle\Passkey',
      ],
      'password_reset' => ['lifetime' => 3600, 'request_interval' => 60],
      'two_factor' => [
        'methods' => ['totp', 'email'],
        'issuer' => 'Austral',
        'encryption_key' => null,
        'required_roles' => [],
        'recovery_codes' => 10,
        'email_code' => ['lifetime' => 600, 'interval' => 60],
        'attempts' => ['limit' => 5, 'interval' => 900],
      ],
      'passkey' => ['relying_party_id' => null, 'relying_party_name' => 'Austral', 'phone' => ['lifetime' => 120, 'unlock_network' => true]],
    ], $this->process([]));
  }

  public function testTheValues(): void
  {
    $config = $this->process([
      'password_reset' => ['lifetime' => 900, 'request_interval' => 0],
    ]);

    self::assertSame(['lifetime' => 900, 'request_interval' => 0], $config['password_reset']);
    self::assertArrayNotHasKey('login_link', $config, 'The login link is enabled by the firewall (security.yaml) and by austral_admin.security.login_link.');
  }

  public function testALifetimeOfAtLeastAMinute(): void
  {
    $this->expectException(InvalidConfigurationException::class);
    $this->process(['password_reset' => ['lifetime' => 59]]);
  }

  /**
   * testTheListsOfTheTwoFactorAuthenticationAreReplaced
   *
   * @return void
   */
  public function testTheListsOfTheTwoFactorAuthenticationAreReplaced(): void
  {
    $config = new Processor()->processConfiguration(new Configuration(), [
      ['two_factor' => ['methods' => ['totp', 'email'], 'required_roles' => ['ROLE_ROOT']]],
      ['two_factor' => ['methods' => ['totp'], 'required_roles' => ['ROLE_ADMIN_ACCESS']]],
    ]);

    self::assertSame(['totp'], $config['two_factor']['methods']);
    self::assertSame(['ROLE_ADMIN_ACCESS'], $config['two_factor']['required_roles']);
  }

  /**
   * invalidTwoFactor
   *
   * @return iterable<string, array{array<string, mixed>}>
   */
  public static function invalidTwoFactor(): iterable
  {
    yield 'an unknown method' => [['methods' => ['sms']]];
    yield 'no method' => [['methods' => []]];
    yield 'an empty issuer' => [['issuer' => '']];
    yield 'no recovery code' => [['recovery_codes' => 0]];
    yield 'a code sent again after its lifetime' => [['email_code' => ['lifetime' => 60, 'interval' => 60]]];
    yield 'a lifetime under a minute' => [['email_code' => ['lifetime' => 59, 'interval' => 0]]];
    yield 'no attempt' => [['attempts' => ['limit' => 0]]];
    yield 'an interval under a minute' => [['attempts' => ['interval' => 59]]];
    yield 'an unknown key' => [['secret' => 'x']];
  }

  /**
   * testAnInvalidTwoFactorAuthenticationIsRefused
   *
   * @param array<string, mixed> $config
   *
   * @return void
   */
  #[DataProvider('invalidTwoFactor')]
  public function testAnInvalidTwoFactorAuthenticationIsRefused(array $config): void
  {
    $this->expectException(InvalidConfigurationException::class);
    $this->process(['two_factor' => $config]);
  }

  /**
   * testThePasskeys
   *
   * @return void
   */
  public function testThePasskeys(): void
  {
    $config = ['relying_party_id' => 'austral.test', 'relying_party_name' => 'My site', 'phone' => ['lifetime' => 300, 'unlock_network' => false]];
    self::assertSame($config, $this->process(['passkey' => $config])['passkey']);

    $this->expectException(InvalidConfigurationException::class);
    $this->process(['passkey' => ['relying_party_name' => '']]);
  }

  /**
   * invalidPhones
   *
   * @return iterable<string, array{array<string, mixed>}>
   */
  public static function invalidPhones(): iterable
  {
    yield 'too short to answer' => [['lifetime' => 59]];
    yield 'longer than the challenge of the passkey' => [['lifetime' => PasskeyChallenges::LIFETIME + 1]];
    yield 'not a number of seconds' => [['lifetime' => '2 minutes']];
    yield 'not a boolean' => [['unlock_network' => 'no']];
    yield 'an unknown option' => [['number' => 3]];
  }

  /**
   * testAnInvalidLoginWithAPhoneIsRefused
   *
   * @param array<string, mixed> $config
   *
   * @return void
   */
  #[DataProvider('invalidPhones')]
  public function testAnInvalidLoginWithAPhoneIsRefused(array $config): void
  {
    $this->expectException(InvalidConfigurationException::class);
    $this->process(['passkey' => ['phone' => $config]]);
  }

  /**
   * @param array<string, mixed> $config
   *
   * @return array<string, mixed>
   */
  private function process(array $config): array
  {
    return new Processor()->processConfiguration(new Configuration(), [$config]);
  }
}
