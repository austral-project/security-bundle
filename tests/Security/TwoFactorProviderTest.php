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

namespace Austral\SecurityBundle\Tests\Security;

use Austral\SecurityBundle\Event\SecurityEvents;
use Austral\SecurityBundle\Event\TwoFactorEmailCodeRequestedEvent;
use Austral\SecurityBundle\Security\TwoFactorProvider;
use Austral\SecurityBundle\Tests\Fixtures\Entity\User;
use Austral\SecurityBundle\Tests\Fixtures\LoggerCollector;
use Austral\SecurityBundle\Tests\Fixtures\SecurityKit;
use Austral\SecurityBundle\TwoFactor\TwoFactorManager;
use PHPUnit\Framework\TestCase;
use Scheb\TwoFactorBundle\Security\TwoFactor\AuthenticationContextInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\Provider\TwoFactorFormRendererInterface;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\Security\Core\Exception\AuthenticationServiceException;
use Symfony\Component\Security\Core\Exception\TooManyLoginAttemptsAuthenticationException;
use Symfony\Component\Security\Core\User\InMemoryUser;
use Symfony\Component\Security\Core\User\UserInterface;

final class TwoFactorProviderTest extends TestCase
{
  /**
   * @var SecurityKit
   */
  private SecurityKit $kit;

  /**
   * @var MockClock
   */
  private MockClock $clock;

  /**
   * @var TwoFactorManager
   */
  private TwoFactorManager $twoFactor;

  /**
   * @var TwoFactorProvider
   */
  private TwoFactorProvider $provider;

  /**
   * @var User
   */
  private User $user;

  /**
   * @var list<string>
   */
  private array $codes = [];

  /**
   * setUp
   *
   * @return void
   */
  protected function setUp(): void
  {
    $this->kit = new SecurityKit();
    $this->clock = new MockClock('2026-12-22 10:00:00');
    $this->twoFactor = $this->kit->twoFactor($this->clock, ['attemptsLimit' => 1]);
    $this->provider = new TwoFactorProvider($this->twoFactor, $this->createStub(TwoFactorFormRendererInterface::class));
    $this->user = $this->kit->user();
    $this->kit->dispatcher->addListener(SecurityEvents::TWO_FACTOR_EMAIL_CODE_REQUESTED, function (TwoFactorEmailCodeRequestedEvent $event): void {
      $this->codes[] = $event->getCode();
    });
  }

  /**
   * testTheSecondStepNeedsAMethod
   *
   * @return void
   */
  public function testTheSecondStepNeedsAMethod(): void
  {
    self::assertFalse($this->provider->beginAuthentication($this->context($this->user)));
    self::assertFalse($this->provider->beginAuthentication($this->context(new InMemoryUser('jane', 'secret'))));

    $this->twoFactor->startTotp($this->user);
    self::assertFalse($this->provider->beginAuthentication($this->context($this->user)), 'Not confirmed yet.');

    $this->enableTotp();
    self::assertTrue($this->provider->beginAuthentication($this->context($this->user)));
  }

  /**
   * testWithoutTheEmailMethodNoCodeIsSent
   *
   * @return void
   */
  public function testWithoutTheEmailMethodNoCodeIsSent(): void
  {
    self::assertTrue($this->provider->needsPreparation());
    $this->provider->prepareAuthentication(new \stdClass());
    $this->provider->prepareAuthentication($this->user);
    $this->enableTotp();
    $this->provider->prepareAuthentication($this->user);
    self::assertSame([], $this->codes);
  }

  /**
   * testTheEmailMethodSendsACode
   *
   * @return void
   */
  public function testTheEmailMethodSendsACode(): void
  {
    $this->enableTotp();
    $this->twoFactor->startEmail($this->user);
    $this->twoFactor->confirm($this->user, TwoFactorManager::METHOD_EMAIL, $this->codes[0]);
    $this->provider->prepareAuthentication($this->user);
    self::assertCount(2, $this->codes);
    $this->provider->prepareAuthentication($this->user);
    self::assertCount(2, $this->codes, 'A login again just after: the code already sent is kept.');

    self::assertTrue($this->provider->validateAuthenticationCode($this->user, $this->codes[1]));
    self::assertFalse($this->provider->validateAuthenticationCode($this->user, $this->codes[1]));
  }

  /**
   * testTheCodeOfAnApplication
   *
   * @return void
   */
  public function testTheCodeOfAnApplication(): void
  {
    $secret = $this->enableTotp();
    $this->clock->sleep(30);

    self::assertFalse($this->provider->validateAuthenticationCode(new \stdClass(), $this->kit->totp($secret, $this->clock)));
    self::assertTrue($this->provider->validateAuthenticationCode($this->user, $this->kit->totp($secret, $this->clock)));
  }

  /**
   * testTooManyCodes
   *
   * @return void
   */
  public function testTooManyCodes(): void
  {
    $secret = $this->enableTotp();
    self::assertFalse($this->provider->validateAuthenticationCode($this->user, $this->kit->totp($secret, $this->clock)), 'Used by the activation.');
    $this->clock->sleep(30);

    $this->expectException(TooManyLoginAttemptsAuthenticationException::class);
    $this->provider->validateAuthenticationCode($this->user, $this->kit->totp($secret, $this->clock));
  }

  /**
   * testWithoutTheKeyTheCodeIsRefusedAndLogged
   *
   * @return void
   */
  public function testWithoutTheKeyTheCodeIsRefusedAndLogged(): void
  {
    $secret = $this->enableTotp();
    $this->clock->sleep(30);
    $logger = new LoggerCollector();
    $provider = new TwoFactorProvider($this->kit->twoFactor($this->clock, key: null), $this->createStub(TwoFactorFormRendererInterface::class), $logger);

    try
    {
      $provider->validateAuthenticationCode($this->user, $this->kit->totp($secret, $this->clock));
      self::fail('The code cannot be checked.');
    }
    catch (AuthenticationServiceException $exception)
    {
      self::assertStringNotContainsString('encryption_key', $exception->getMessage(), 'The page of the login shows nothing of the configuration.');
    }
    self::assertCount(1, $logger->messages);
    self::assertStringContainsString('critical: The two-factor code cannot be checked: "austral_security.two_factor.encryption_key"', $logger->messages[0]);
    self::assertStringNotContainsString($secret, $logger->messages[0]);
  }

  /**
   * testWithAnotherKeyTheCodeIsRefusedAndLogged
   *
   * @return void
   */
  public function testWithAnotherKeyTheCodeIsRefusedAndLogged(): void
  {
    $secret = $this->enableTotp();
    $encrypted = (string) $this->user->getTwoFactorSecret();
    $this->clock->sleep(30);
    $code = $this->kit->totp($secret, $this->clock);
    $key = base64_encode(str_repeat('o', 32));
    $logger = new LoggerCollector();

    try
    {
      new TwoFactorProvider($this->kit->twoFactor($this->clock, key: $key), $this->createStub(TwoFactorFormRendererInterface::class), $logger)->validateAuthenticationCode($this->user, $code);
      self::fail('The secret cannot be decrypted.');
    }
    catch (AuthenticationServiceException)
    {
      self::assertCount(1, $logger->messages);
      foreach ([$secret, $encrypted, $code, $key] as $value)
      {
        self::assertStringNotContainsString($value, $logger->messages[0]);
      }
    }
  }

  /**
   * testWithoutTheKeyThePageOfTheCodeIsStillShown
   *
   * @return void
   */
  public function testWithoutTheKeyThePageOfTheCodeIsStillShown(): void
  {
    $this->twoFactor->startEmail($this->user);
    $this->twoFactor->confirm($this->user, TwoFactorManager::METHOD_EMAIL, $this->codes[0]);
    $logger = new LoggerCollector();

    new TwoFactorProvider($this->kit->twoFactor($this->clock, key: null), $this->createStub(TwoFactorFormRendererInterface::class), $logger)->prepareAuthentication($this->user);

    self::assertCount(1, $this->codes, 'Nothing sent.');
    self::assertCount(1, $logger->messages);
    self::assertStringStartsWith('critical: The two-factor code cannot be sent', $logger->messages[0]);
  }

  /**
   * enableTotp
   *
   * @return string
   */
  private function enableTotp(): string
  {
    $secret = $this->twoFactor->startTotp($this->user)->secret;
    $this->twoFactor->confirm($this->user, TwoFactorManager::METHOD_TOTP, $this->kit->totp($secret, $this->clock));

    return $secret;
  }

  /**
   * context
   *
   * @param UserInterface $user
   *
   * @return AuthenticationContextInterface
   */
  private function context(UserInterface $user): AuthenticationContextInterface
  {
    $context = $this->createStub(AuthenticationContextInterface::class);
    $context->method('getUser')->willReturn($user);

    return $context;
  }
}
