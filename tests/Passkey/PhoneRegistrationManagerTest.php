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

namespace Austral\SecurityBundle\Tests\Passkey;

use Austral\SecurityBundle\Exception\InvalidPasskeyException;
use Austral\SecurityBundle\Exception\InvalidPhoneRegistrationException;
use Austral\SecurityBundle\Exception\TooManyPhoneRegistrationsException;
use Austral\SecurityBundle\Passkey\PasskeyManager;
use Austral\SecurityBundle\Passkey\PhoneGuard;
use Austral\SecurityBundle\Passkey\PhoneLoginManager;
use Austral\SecurityBundle\Passkey\PhoneRegistration;
use Austral\SecurityBundle\Passkey\PhoneRegistrationManager;
use Austral\SecurityBundle\Tests\Fixtures\Entity\User;
use Austral\SecurityBundle\Tests\Fixtures\LoggerCollector;
use Austral\SecurityBundle\Tests\Fixtures\PasskeyDevice;
use Austral\SecurityBundle\Tests\Fixtures\SecurityKit;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;

/**
 * A passkey added on a phone by a user of a computer: each device is a request with its own session and its address.
 */
final class PhoneRegistrationManagerTest extends TestCase
{
  /**
   * Public addresses: those of the documentation (RFC 5737) are private for PhoneGuard.
   */
  private const string IP = '11.22.33.44';
  private const string OTHER_IP = '11.22.33.45';

  /**
   * @var SecurityKit
   */
  private SecurityKit $kit;

  /**
   * @var MockClock
   */
  private MockClock $clock;

  /**
   * @var ArrayAdapter
   */
  private ArrayAdapter $cache;

  /**
   * @var LoggerCollector
   */
  private LoggerCollector $logger;

  /**
   * @var PasskeyManager
   */
  private PasskeyManager $passkeys;

  /**
   * @var PhoneRegistrationManager
   */
  private PhoneRegistrationManager $manager;

  /**
   * @var User
   */
  private User $user;

  /**
   * @var Request
   */
  private Request $computer;

  /**
   * setUp
   *
   * @return void
   */
  protected function setUp(): void
  {
    $this->kit = new SecurityKit();
    $this->clock = new MockClock('2026-12-29 10:00:00');
    $this->cache = new ArrayAdapter();
    $this->logger = new LoggerCollector();
    $this->passkeys = $this->kit->passkeyManager($this->clock);
    $this->manager = $this->manager();
    $this->user = $this->kit->user('jane@austral.test');
    $this->computer = $this->request();
  }

  /**
   * testAPasskeyIsAddedOnAPhone
   *
   * @return void
   */
  public function testAPasskeyIsAddedOnAPhone(): void
  {
    self::assertNull($this->current());
    $registration = $this->manager->start($this->computer, $this->user);
    self::assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $registration->id);
    self::assertSame([PhoneRegistration::STATUS_PENDING, 'jane@austral.test', self::IP, null, []], [$registration->status, $registration->account, $registration->ip, $registration->number, $registration->choices]);
    self::assertEquals($registration, $this->current());
    self::assertEquals($registration, $this->manager->retrieve($registration->id));

    $phone = $this->request(server: ['HTTP_USER_AGENT' => str_repeat('a', 5000)]);
    self::assertNull($this->manager->claimed($phone, $registration->id), 'Opening the link is not taking it.');
    $claimed = $this->manager->claim($phone, $registration->id);
    self::assertSame(PhoneRegistration::STATUS_CLAIMED, $this->current()?->status);
    self::assertContains($claimed->number, $claimed->choices);
    self::assertCount(3, array_unique($claimed->choices));
    self::assertSame(512, \strlen($claimed->userAgent));
    self::assertTrue($claimed->isSameNetwork);
    self::assertNull($claimed->options, 'The phone gets nothing before the computer says so.');

    $this->manager->confirm($this->computer, $this->user, (int) $claimed->number);
    $confirmed = $this->manager->claimed($phone, $registration->id);
    self::assertSame(PhoneRegistration::STATUS_CONFIRMED, $confirmed?->status);
    $device = new PasskeyDevice();
    $this->manager->complete($phone, $registration->id, $device->create((string) $confirmed->options));
    self::assertSame(PhoneRegistration::STATUS_COMPLETED, $this->current()?->status);
    self::assertFalse($this->passkeys->hasPasskey($this->user), 'The computer saves it.');

    self::assertSame('My phone', $this->manager->register($this->computer, $this->user, 'My phone')->getName());
    self::assertNull($this->current());
    self::assertNull($this->manager->claimed($phone, $registration->id));
    $this->assertRefused(fn () => $this->manager->register($this->computer, $this->user, 'Again'));
    self::assertCount(1, $this->passkeys->selectByUser($this->user));

    $login = $this->request();
    self::assertSame($this->user->getId(), $this->passkeys->verify($login, $device->get($this->passkeys->startLogin($login)))->getUser()->getId());
  }

  /**
   * testAWrongNumberEndsTheRegistration
   *
   * @return void
   */
  public function testAWrongNumberEndsTheRegistration(): void
  {
    [$phone, $registration] = $this->claim();
    $wrong = array_values(array_diff($registration->choices, [$registration->number]))[0];

    $this->assertRefused(fn () => $this->manager->confirm($this->computer, $this->user, $wrong), 'number');
    self::assertSame(PhoneRegistration::STATUS_REFUSED, $this->current()?->status);
    self::assertSame(PhoneRegistration::STATUS_REFUSED, $this->manager->claimed($phone, $registration->id)?->status);
    $this->assertRefused(fn () => $this->manager->confirm($this->computer, $this->user, (int) $registration->number), 'not claimed');
    $this->assertRefused(fn () => $this->manager->complete($phone, $registration->id, '{}'), 'not confirmed');
  }

  /**
   * testTheUserRefusesAPhone
   *
   * @return void
   */
  public function testTheUserRefusesAPhone(): void
  {
    $this->manager->refuse($this->computer, $this->user);
    self::assertSame([], $this->logger->messages);
    // Also once the phone is accepted, and once the passkey is made
    foreach (['claim', 'confirm', 'complete'] as $step)
    {
      [$phone, $registration] = $this->{$step}();
      $this->manager->refuse($this->computer, $this->user);
      self::assertSame(PhoneRegistration::STATUS_REFUSED, $this->manager->claimed($phone, $registration->id)?->status, $step);
      self::assertNull($this->manager->claimed($phone, $registration->id)->options, $step);
      $this->assertRefused(fn () => $this->manager->register($this->computer, $this->user, 'Phone'), 'not completed');
    }
    self::assertFalse($this->passkeys->hasPasskey($this->user));
    self::assertStringContainsString('does not know this phone', implode("\n", $this->logger->messages));
  }

  /**
   * testOnlyTheFirstPhoneGoesOn
   * Someone else has seen the QR code.
   *
   * @return void
   */
  public function testOnlyTheFirstPhoneGoesOn(): void
  {
    [$phone, $registration] = $this->claim();
    $other = $this->request();
    self::assertNull($this->manager->retrieve($registration->id));
    $this->assertRefused(fn () => $this->manager->claim($other, $registration->id), 'already taken');

    $this->manager->confirm($this->computer, $this->user, (int) $registration->number);
    $options = (string) $this->manager->claimed($phone, $registration->id)?->options;
    self::assertNull($this->manager->claimed($other, $registration->id));
    // Even with the right id in his session
    foreach ([['id' => $registration->id, 'claim' => str_repeat('0', 32)], ['id' => $registration->id], 'text', ['id' => $registration->id, 'claim' => []]] as $values)
    {
      $other->getSession()->set('_austral_security_phone_registration_claim', $values);
      self::assertNull($this->manager->claimed($other, $registration->id));
      $this->assertRefused(fn () => $this->manager->complete($other, $registration->id, new PasskeyDevice()->create($options)));
    }
    self::assertSame(PhoneRegistration::STATUS_CONFIRMED, $this->current()?->status);
  }

  /**
   * testTheSessionOfThePhoneGetsANewId
   *
   * @return void
   */
  public function testTheSessionOfThePhoneGetsANewId(): void
  {
    $registration = $this->manager->start($this->computer, $this->user);
    $phone = $this->request();
    $phone->getSession()->set('kept', true);
    $before = $phone->getSession()->getId();
    $this->manager->claim($phone, $registration->id);

    self::assertNotSame($before, $phone->getSession()->getId());
    self::assertTrue($phone->getSession()->get('kept'));
    self::assertNotNull($this->manager->claimed($phone, $registration->id));
  }

  /**
   * testTwoPhonesAtTheSameTime
   * Both have seen it free: only the last one saved has the claim.
   *
   * @return void
   */
  public function testTwoPhonesAtTheSameTime(): void
  {
    $registration = $this->manager->start($this->computer, $this->user);
    $first = $this->request();
    $second = $this->request();
    $pending = $this->cache->getItem(array_keys($this->cache->getValues())[1])->get();
    self::assertInstanceOf(PhoneRegistration::class, $pending);
    $this->manager->claim($first, $registration->id);
    $this->cache->save($this->cache->getItem(array_keys($this->cache->getValues())[1])->set($pending));
    $this->manager->claim($second, $registration->id);

    self::assertNull($this->manager->claimed($first, $registration->id));
    self::assertNotNull($this->manager->claimed($second, $registration->id));
  }

  /**
   * testAPhoneOnAnotherNetwork
   *
   * @return void
   */
  public function testAPhoneOnAnotherNetwork(): void
  {
    [$phone, $registration] = $this->claim(self::OTHER_IP);
    self::assertFalse($registration->isSameNetwork);
    $this->assertRefused(fn () => $this->manager->confirm($this->computer, $this->user, (int) $registration->number), 'another network');
    self::assertSame(PhoneRegistration::STATUS_CLAIMED, $this->current()?->status, 'Not refused for good.');

    $this->manager->unlock($this->computer, $this->user);
    $unlocked = $this->current();
    self::assertTrue($unlocked?->isSameNetwork);
    self::assertSame($registration->number, $unlocked->number);
    $this->manager->confirm($this->computer, $this->user, (int) $registration->number);
    self::assertNotNull($this->manager->claimed($phone, $registration->id)?->options);
    $this->assertRefused(fn () => $this->manager->unlock($this->computer, $this->user), 'not claimed');
  }

  /**
   * testAnotherNetworkIsNeverAccepted
   *
   * @return void
   */
  public function testAnotherNetworkIsNeverAccepted(): void
  {
    $this->manager = $this->manager(unlockNetwork: false);
    $registration = $this->manager->start($this->computer, $this->user);
    $phone = $this->request(self::OTHER_IP);
    self::assertFalse($this->manager->isAccepted($registration, $phone));
    $this->assertRefused(fn () => $this->manager->claim($phone, $registration->id), 'network');

    $phone = $this->request();
    self::assertTrue($this->manager->isAccepted($registration, $phone), 'The registration goes on: the phone joins the Wi-Fi.');
    $this->manager->claim($phone, $registration->id);
    $this->assertRefused(fn () => $this->manager->unlock($this->computer, $this->user), 'never accepted');
  }

  /**
   * testTheRegistrationIsTheOneOfItsUser
   *
   * @return void
   */
  public function testTheRegistrationIsTheOneOfItsUser(): void
  {
    [, $registration] = $this->complete();
    $other = $this->kit->user('john@austral.test');
    self::assertNull($this->manager->current($this->computer, $other), 'Another user in the same session.');
    $this->assertRefused(fn () => $this->manager->register($this->computer, $other, 'Phone'));
    self::assertNull($this->manager->current($this->request(), $this->user), 'Another session of the user.');
    self::assertNotNull($this->current());
    self::assertFalse($this->passkeys->hasPasskey($other));
    self::assertNull($this->manager->retrieve($registration->id));
  }

  /**
   * testTheStepsHaveAnEnd
   *
   * @return void
   */
  public function testTheStepsHaveAnEnd(): void
  {
    $registration = $this->manager->start($this->computer, $this->user);
    $this->clock->sleep(119);
    $phone = $this->request();
    $claimed = $this->manager->claim($phone, $registration->id);
    self::assertEquals($registration->expiresAt, $claimed->expiresAt, 'The phone does not make it longer.');
    $this->manager->confirm($this->computer, $this->user, (int) $claimed->number);
    $this->clock->sleep(119);
    self::assertNotNull($this->manager->claimed($phone, $registration->id), 'A new time for the phone.');
    $this->clock->sleep(1);
    self::assertNull($this->manager->claimed($phone, $registration->id));
    self::assertNull($this->current());

    $this->manager->start($this->computer, $this->user);
    $this->clock->sleep(120);
    self::assertNull($this->current());

    $this->complete();
    $this->clock->sleep(600);
    self::assertNull($this->current());
    self::assertFalse($this->passkeys->hasPasskey($this->user));
  }

  /**
   * testANewCodeReplacesThePreviousOne
   *
   * @return void
   */
  public function testANewCodeReplacesThePreviousOne(): void
  {
    [$phone, $first] = $this->claim();
    $second = $this->manager->start($this->computer, $this->user);
    self::assertNotSame($first->id, $second->id);
    self::assertNull($this->manager->claimed($phone, $first->id));

    $this->manager->cancel($this->computer);
    self::assertNull($this->current());
    self::assertNull($this->manager->retrieve($second->id));
  }

  /**
   * testTheAnswerOfThePhoneIsChecked
   *
   * @return void
   */
  public function testTheAnswerOfThePhoneIsChecked(): void
  {
    [$phone, $registration] = $this->confirm();
    foreach (['', str_repeat('a', 65537)] as $response)
    {
      $this->assertRefused(fn () => $this->manager->complete($phone, $registration->id, $response), 'empty or too long');
    }
    // The options of another registration
    $other = $this->passkeys->startRegistration($this->user, $this->request());
    foreach (['{}', new PasskeyDevice()->create($other)] as $i => $response)
    {
      if ($i > 0)
      {
        [$phone, $registration] = $this->confirm();
      }
      $this->manager->complete($phone, $registration->id, $response);
      try
      {
        $this->manager->register($this->computer, $this->user, 'Phone');
        self::fail('InvalidPasskeyException expected.');
      }
      catch (InvalidPasskeyException)
      {
        self::assertNull($this->current(), 'Used once.');
      }
    }
    self::assertFalse($this->passkeys->hasPasskey($this->user));
  }

  /**
   * testTheCodesOfANetworkAreLimited
   *
   * @return void
   */
  public function testTheCodesOfANetworkAreLimited(): void
  {
    for ($i = 0; $i < 30; ++$i)
    {
      $last = $this->manager->start($this->computer, $this->user);
    }
    try
    {
      $this->manager->start($this->computer, $this->user);
      self::fail('TooManyPhoneRegistrationsException expected.');
    }
    catch (TooManyPhoneRegistrationsException $exception)
    {
      self::assertSame(600, $exception->getInterval());
    }
    self::assertEquals($last, $this->current(), 'The code in progress goes on.');
    $logins = new PhoneLoginManager($this->passkeys, new PhoneGuard($this->cache, $this->clock), $this->cache, $this->clock);
    self::assertSame(self::IP, $logins->start($this->request())->ip, 'The logins have their own limit.');
  }

  /**
   * testTheIdIsNotAKeyOfTheCache
   *
   * @return void
   */
  public function testTheIdIsNotAKeyOfTheCache(): void
  {
    $registration = $this->manager->start($this->computer, $this->user);
    self::assertStringNotContainsString($registration->id, implode(' ', array_keys($this->cache->getValues())));
    foreach (['', '{}()/\@:', '../x', str_repeat('0', 32)] as $id)
    {
      self::assertNull($this->manager->retrieve($id));
      self::assertNull($this->manager->claimed($this->computer, $id));
    }
  }

  /**
   * testAUserWithoutEmail
   *
   * @return void
   */
  public function testAUserWithoutEmail(): void
  {
    $this->user->setUsername('jane')->setEmail('');
    self::assertSame('jane', $this->manager->start($this->computer, $this->user)->account);
  }

  /**
   * claim
   *
   * @param string $ip Of the phone
   *
   * @return array{Request, PhoneRegistration} The phone, and the registration that it has taken
   */
  private function claim(string $ip = self::IP): array
  {
    $phone = $this->request($ip);

    return [$phone, $this->manager->claim($phone, $this->manager->start($this->computer, $this->user)->id)];
  }

  /**
   * confirm
   *
   * @return array{Request, PhoneRegistration} The phone, and the registration accepted on the computer
   */
  private function confirm(): array
  {
    [$phone, $registration] = $this->claim();
    $this->manager->confirm($this->computer, $this->user, (int) $registration->number);

    return [$phone, $this->manager->claimed($phone, $registration->id) ?? throw new \LogicException('Not confirmed.')];
  }

  /**
   * complete
   *
   * @return array{Request, PhoneRegistration} The phone, and the registration with its passkey
   */
  private function complete(): array
  {
    [$phone, $registration] = $this->confirm();
    $this->manager->complete($phone, $registration->id, new PasskeyDevice()->create((string) $registration->options));

    return [$phone, $registration];
  }

  /**
   * current
   *
   * @return PhoneRegistration|null
   *
   * @phpstan-impure the steps change it between two calls
   */
  private function current(): ?PhoneRegistration
  {
    return $this->manager->current($this->computer, $this->user);
  }

  /**
   * manager
   *
   * @param bool $unlockNetwork
   *
   * @return PhoneRegistrationManager
   */
  private function manager(bool $unlockNetwork = true): PhoneRegistrationManager
  {
    return new PhoneRegistrationManager($this->passkeys, new PhoneGuard($this->cache, $this->clock), $this->cache, $this->clock, 120, $unlockNetwork, $this->logger);
  }

  /**
   * request
   *
   * @param string                $ip
   * @param array<string, string> $server
   *
   * @return Request With its own session
   */
  private function request(string $ip = self::IP, array $server = []): Request
  {
    $request = Request::create(PasskeyDevice::ORIGIN.'/', server: $server + ['REMOTE_ADDR' => $ip]);
    $request->setSession(new Session(new MockArraySessionStorage()));

    return $request;
  }

  /**
   * assertRefused
   *
   * @param \Closure(): mixed $action
   * @param string            $message In the message of the exception, for the log
   *
   * @return void
   */
  private function assertRefused(\Closure $action, string $message = ''): void
  {
    try
    {
      $action();
    }
    catch (InvalidPhoneRegistrationException $exception)
    {
      self::assertStringContainsString($message, $exception->getMessage());

      return;
    }
    self::fail('InvalidPhoneRegistrationException expected.');
  }
}
