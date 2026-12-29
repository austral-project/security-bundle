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
use Austral\SecurityBundle\Exception\InvalidPhoneLoginException;
use Austral\SecurityBundle\Exception\TooManyPhoneLoginsException;
use Austral\SecurityBundle\Passkey\PasskeyManager;
use Austral\SecurityBundle\Passkey\PhoneGuard;
use Austral\SecurityBundle\Passkey\PhoneLogin;
use Austral\SecurityBundle\Passkey\PhoneLoginManager;
use Austral\SecurityBundle\Tests\Fixtures\Entity\User;
use Austral\SecurityBundle\Tests\Fixtures\LoggerCollector;
use Austral\SecurityBundle\Tests\Fixtures\PasskeyDevice;
use Austral\SecurityBundle\Tests\Fixtures\SecurityKit;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Clock\ClockInterface;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;

/**
 * The login of a computer with the passkey of a phone: each one is a request with its own session and its address.
 */
final class PhoneLoginManagerTest extends TestCase
{
  /**
   * Public addresses: those of the documentation (RFC 5737) are private for the manager.
   */
  private const string IP = '11.22.33.44';
  private const string OTHER_IP = '11.22.33.45';
  private const string IPV6 = '2a00:1234:5678:9abc::1';
  private const string PROXY = '10.0.0.1';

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
   * @var PhoneLoginManager
   */
  private PhoneLoginManager $manager;

  /**
   * @var User
   */
  private User $user;

  /**
   * @var PasskeyDevice
   */
  private PasskeyDevice $device;

  /**
   * setUp
   *
   * @return void
   */
  protected function setUp(): void
  {
    $this->kit = new SecurityKit();
    $this->clock = new MockClock('2026-12-28 10:00:00');
    $this->cache = new ArrayAdapter();
    $this->logger = new LoggerCollector();
    $this->passkeys = $this->kit->passkeyManager($this->clock);
    $this->manager = $this->manager();
    $this->user = $this->kit->user('jane@austral.test');
    $this->device = new PasskeyDevice();
    $request = $this->request();
    $this->passkeys->register($this->user, $request, $this->device->create($this->passkeys->startRegistration($this->user, $request)), 'Phone');
  }

  /**
   * tearDown
   *
   * @return void
   */
  protected function tearDown(): void
  {
    Request::setTrustedProxies([], Request::HEADER_X_FORWARDED_FOR);
  }

  /**
   * testTheLoginOfAComputer
   *
   * @return void
   */
  public function testTheLoginOfAComputer(): void
  {
    $computer = $this->request(server: ['HTTP_USER_AGENT' => 'Firefox on Linux']);
    self::assertNull($this->manager->current($computer));
    $login = $this->manager->start($computer);

    self::assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $login->id);
    self::assertSame([self::IP, 'Firefox on Linux', PhoneLogin::STATUS_PENDING, null], [$login->ip, $login->userAgent, $login->status, $login->userId]);
    self::assertEquals($this->clock->now(), $login->createdAt);
    self::assertEquals($this->clock->now()->modify('+120 seconds'), $login->expiresAt);
    self::assertEquals($login, $this->manager->current($computer));
    self::assertEquals($login, $this->manager->retrieve($login->id));
    self::assertNull($this->manager->consume($computer), 'Not approved yet.');
    self::assertNotNull($this->manager->current($computer), 'Asking for it does not remove it.');

    $phone = $this->request();
    $this->approve($login, $phone);
    self::assertSame(PhoneLogin::STATUS_APPROVED, $this->manager->current($computer)?->status);
    self::assertNull($this->manager->retrieve($login->id), 'The phone no longer has anything to answer.');
    self::assertNull($this->manager->current($phone), 'Nothing in the session of the phone.');
    self::assertNull($this->manager->consume($phone));

    self::assertSame($this->user->getId(), $this->manager->consume($computer));
    self::assertNull($this->manager->consume($computer), 'Once.');
    self::assertNull($this->manager->current($computer));
    $this->assertRefused(fn () => $this->approve($login), 'unknown, expired or already answered');
  }

  /**
   * testTheNumbers
   *
   * @return void
   */
  public function testTheNumbers(): void
  {
    $positions = [];
    for ($i = 0; $i < 200; ++$i)
    {
      // Another network each time: no limit
      $login = $this->manager->start($this->request('11.22.'.$i.'.1'));
      self::assertCount(3, array_unique($login->choices));
      self::assertGreaterThanOrEqual(10, min($login->choices));
      self::assertLessThanOrEqual(99, max($login->choices));
      $position = array_search($login->number, $login->choices, true);
      self::assertIsInt($position);
      $positions[$position] = true;
    }
    self::assertCount(3, $positions, 'The number of the computer is not always at the same place.');
  }

  /**
   * testALongUserAgentIsCut
   *
   * @return void
   */
  public function testALongUserAgentIsCut(): void
  {
    self::assertSame(512, \strlen($this->manager->start($this->request(server: ['HTTP_USER_AGENT' => str_repeat('a', 5000)]))->userAgent));
    $request = $this->request();
    $request->headers->remove('User-Agent');
    self::assertSame('', $this->manager->start($request)->userAgent);
  }

  /**
   * testASessionHasOneLogin
   *
   * @return void
   */
  public function testASessionHasOneLogin(): void
  {
    $computer = $this->request();
    $other = $this->request();
    $otherLogin = $this->manager->start($other);
    $first = $this->manager->start($computer);
    $second = $this->manager->start($computer);

    self::assertNotSame($first->id, $second->id);
    self::assertNull($this->manager->retrieve($first->id), 'The previous QR code no longer works.');
    $this->assertRefused(fn () => $this->approve($first), 'unknown, expired or already answered');
    self::assertSame($second->id, $this->manager->current($computer)?->id);
    self::assertSame($otherLogin->id, $this->manager->current($other)?->id, 'Another session.');

    $this->approve($second);
    $this->manager->start($computer);
    self::assertNull($this->manager->consume($computer), 'An approved login is replaced too.');
  }

  /**
   * testTheSessionGetsANewId
   *
   * @return void
   */
  public function testTheSessionGetsANewId(): void
  {
    $computer = $this->request();
    $computer->getSession()->set('kept', true);
    $before = $computer->getSession()->getId();
    $this->manager->start($computer);

    self::assertNotSame($before, $computer->getSession()->getId());
    self::assertTrue($computer->getSession()->get('kept'));
  }

  /**
   * testTheIdIsNotAKeyOfTheCache
   *
   * @return void
   */
  public function testTheIdIsNotAKeyOfTheCache(): void
  {
    $login = $this->manager->start($this->request());

    self::assertNotSame([], $this->cache->getValues());
    self::assertStringNotContainsString($login->id, implode(' ', array_keys($this->cache->getValues())));
  }

  /**
   * testAnUnknownId
   *
   * @return void
   */
  public function testAnUnknownId(): void
  {
    foreach (['', str_repeat('0', 32), '{}()/\@:', '../x'] as $id)
    {
      self::assertNull($this->manager->retrieve($id));
      $this->manager->refuse($id);
      $this->assertRefused(fn () => $this->manager->approve($this->request(), $id, 10, '{}'), 'unknown, expired or already answered');
    }
  }

  /**
   * testAnAnswerDoesNotMakeTheLoginLonger
   *
   * @return void
   */
  public function testAnAnswerDoesNotMakeTheLoginLonger(): void
  {
    $computer = $this->request();
    $login = $this->manager->start($computer);
    $this->clock->sleep(119);
    $this->approve($login);
    self::assertEquals($login->expiresAt, $this->manager->current($computer)?->expiresAt);

    $this->clock->sleep(1);
    self::assertNull($this->manager->current($computer));
    self::assertNull($this->manager->consume($computer), 'Approved, but too late.');
  }

  /**
   * testAnExpiredLogin
   *
   * @return void
   */
  public function testAnExpiredLogin(): void
  {
    $manager = $this->manager(lifetime: 60);
    $computer = $this->request();
    $login = $manager->start($computer);
    $this->clock->sleep(60);

    self::assertNull($manager->retrieve($login->id));
    self::assertNull($manager->current($computer));
    $this->assertRefused(fn () => $this->approve($login, manager: $manager), 'unknown, expired or already answered');
    self::assertNotSame($login->id, $manager->start($computer)->id);
  }

  /**
   * testTheLoginsOfANetworkAreLimited
   *
   * @return void
   */
  public function testTheLoginsOfANetworkAreLimited(): void
  {
    for ($i = 0; $i < 30; ++$i)
    {
      $this->manager->start($this->request());
    }
    $computer = $this->request();
    try
    {
      $this->manager->start($computer);
      self::fail('TooManyPhoneLoginsException expected.');
    }
    catch (TooManyPhoneLoginsException $exception)
    {
      self::assertSame(600, $exception->getInterval());
    }
    self::assertNull($this->manager->current($computer));
    $this->manager->start($this->request(self::OTHER_IP));

    $this->clock->sleep(599);
    $this->assertLimited(self::IP);
    $this->clock->sleep(1);
    $this->manager->start($computer);
    self::assertNotNull($this->manager->current($computer), 'A new interval.');
  }

  /**
   * testTheLimitKeepsTheLoginOfTheSession
   *
   * @return void
   */
  public function testTheLimitKeepsTheLoginOfTheSession(): void
  {
    $computer = $this->request();
    $login = $this->manager->start($computer);
    for ($i = 1; $i < 30; ++$i)
    {
      $login = $this->manager->start($computer);
    }
    try
    {
      $this->manager->start($computer);
      self::fail('TooManyPhoneLoginsException expected.');
    }
    catch (TooManyPhoneLoginsException)
    {
      self::assertSame($login->id, $this->manager->current($computer)?->id);
    }
  }

  /**
   * testTheAddressesOfANetworkShareTheLimit
   * An IPv6 device chooses the end of its address; an address that is not reliable has its own limit.
   *
   * @return void
   */
  public function testTheAddressesOfANetworkShareTheLimit(): void
  {
    for ($i = 1; $i <= 30; ++$i)
    {
      $this->manager->start($this->request('2a00:1234:5678:9abc::'.dechex($i)));
      $this->manager->start($this->request('192.168.1.10'));
    }
    $this->assertLimited('2a00:1234:5678:9abc:ffff::1');
    $this->assertLimited('192.168.1.10');
    foreach (['2a00:1234:5678:9abd::1', '192.168.1.11'] as $ip)
    {
      $computer = $this->request($ip);
      self::assertSame($this->manager->start($computer)->id, $this->manager->current($computer)?->id, "Another network, {$ip}.");
    }
  }

  /**
   * testAWrongNumberEndsTheLogin
   *
   * @return void
   */
  public function testAWrongNumberEndsTheLogin(): void
  {
    foreach (['a choice of the page', 'zero'] as $wrong)
    {
      $computer = $this->request();
      $login = $this->manager->start($computer);
      $number = 'zero' === $wrong ? 0 : array_values(array_diff($login->choices, [$login->number]))[0];
      $this->assertRefused(fn () => $this->approve($login, number: $number), 'the number is not the one');

      self::assertSame(PhoneLogin::STATUS_REFUSED, $this->manager->current($computer)?->status);
      self::assertEquals($login->expiresAt, $this->manager->current($computer)->expiresAt);
      $this->assertRefused(fn () => $this->approve($login), 'unknown, expired or already answered');
      self::assertNull($this->manager->consume($computer), 'No second try.');
    }
  }

  /**
   * testARefusedPasskeyDoesNotEndTheLogin
   *
   * @return void
   */
  public function testARefusedPasskeyDoesNotEndTheLogin(): void
  {
    $computer = $this->request();
    $login = $this->manager->start($computer);
    $locked = clone $this->device;
    $locked->userVerified = false;
    $elsewhere = clone $this->device;
    $elsewhere->origin = 'https://www.austral-other.test';
    foreach ([$locked, $elsewhere, new PasskeyDevice()] as $device)
    {
      $device->userHandle ??= $this->user->getId();
      $exception = $this->assertRefused(fn () => $this->approve($login, device: $device));
      self::assertInstanceOf(InvalidPasskeyException::class, $exception->getPrevious());
    }
    $this->assertRefused(fn () => $this->manager->approve($this->request(), $login->id, $login->number, 'x'));
    self::assertNull($this->manager->consume($computer));

    $this->approve($login);
    self::assertSame($this->user->getId(), $this->manager->consume($computer));
  }

  /**
   * testAResponseIsTheOneOfTheSessionOfThePhone
   *
   * @return void
   */
  public function testAResponseIsTheOneOfTheSessionOfThePhone(): void
  {
    $login = $this->manager->start($this->request());
    $response = $this->device->get($this->passkeys->startLogin($this->request()));

    $this->assertRefused(fn () => $this->manager->approve($this->request(), $login->id, $login->number, $response));
    self::assertSame(PhoneLogin::STATUS_PENDING, $this->manager->retrieve($login->id)?->status);
  }

  /**
   * networks
   *
   * @return iterable<string, array{array<string, string>, array<string, string>, bool}>
   */
  public static function networks(): iterable
  {
    $ip = static fn (string $address): array => ['REMOTE_ADDR' => $address];
    $proxied = static fn (string $address): array => ['REMOTE_ADDR' => self::PROXY, 'HTTP_X_FORWARDED_FOR' => $address];

    yield 'the same IPv4 address' => [$ip(self::IP), $ip(self::IP), true];
    yield 'another IPv4 address' => [$ip(self::IP), $ip(self::OTHER_IP), false];
    yield 'the same IPv6 address' => [$ip(self::IPV6), $ip(self::IPV6), true];
    yield 'the same /64' => [$ip(self::IPV6), $ip('2a00:1234:5678:9abc:ffff:ffff:ffff:ffff'), true];
    yield 'another /64' => [$ip(self::IPV6), $ip('2a00:1234:5678:9abd::1'), false];
    yield 'IPv4 and IPv6' => [$ip(self::IP), $ip(self::IPV6), false];
    yield 'IPv4 written in IPv6' => [$ip('::ffff:'.self::IP), $ip(self::IP), true];
    yield 'two IPv4 addresses written in IPv6' => [$ip('::ffff:'.self::IP), $ip('::ffff:'.self::OTHER_IP), false];
    yield 'IPv4 through NAT64' => [$ip('64:ff9b::11.22.33.44'), $ip(self::IP), true];
    yield 'two IPv4 addresses through NAT64' => [$ip('64:ff9b::11.22.33.44'), $ip('64:ff9b::11.22.33.45'), false];
    foreach (['64:ff9b::192.168.1.10', '127.0.0.1', '10.0.0.2', '172.16.0.1', '192.168.1.10', '100.64.0.1', '::1', 'fe80::1', 'fd00::1', '::ffff:192.168.1.10'] as $address)
    {
      yield "a private address, {$address}" => [$ip($address), $ip($address), false];
    }
    yield 'no address' => [[], [], false];
    yield 'not an address' => [$ip('unknown'), $ip('unknown'), false];
    yield 'behind a proxy that is not declared' => [$ip(self::IP) + ['HTTP_X_FORWARDED_FOR' => '11.0.0.1'], $ip(self::IP) + ['HTTP_X_FORWARDED_FOR' => '11.0.0.2'], false];
    yield 'behind a proxy that is not declared, Forwarded' => [$ip(self::IP) + ['HTTP_FORWARDED' => 'for=11.0.0.1'], $ip(self::IP) + ['HTTP_FORWARDED' => 'for=11.0.0.1'], false];
    foreach (['HTTP_X_REAL_IP' => '11.0.0.1', 'HTTP_X_FORWARDED_PROTO' => 'https', 'HTTP_X_FORWARDED_HOST' => 'www.austral.test', 'HTTP_VIA' => '1.1 proxy'] as $header => $value)
    {
      yield "behind a proxy that is not declared, {$header}" => [$ip(self::IP) + [$header => $value], $ip(self::IP) + [$header => $value], false];
    }
    yield 'behind a declared proxy with the other headers' => [$proxied(self::IP) + ['HTTP_X_FORWARDED_PROTO' => 'https', 'HTTP_VIA' => '1.1 proxy'], $proxied(self::IP), true];
    yield 'only the phone sends the header' => [$ip(self::IP), $ip(self::IP) + ['HTTP_X_FORWARDED_FOR' => self::IP], false];
    yield 'only the computer sends the header' => [$ip(self::IP) + ['HTTP_X_FORWARDED_FOR' => self::IP], $ip(self::IP), false];
    yield 'behind a declared proxy' => [$proxied(self::IP), $proxied(self::IP), true];
    yield 'behind a declared proxy, two addresses' => [$proxied(self::IP), $proxied(self::OTHER_IP), false];
    yield 'behind a declared proxy without the header' => [$ip(self::PROXY), $ip(self::PROXY), false];
    yield 'behind a declared proxy, itself behind another one' => [$proxied('11.0.0.1, '.self::IP), $proxied('11.0.0.1, '.self::IP), false];
    yield 'behind a declared proxy, private addresses' => [$proxied('192.168.1.10'), $proxied('192.168.1.10'), false];
  }

  /**
   * testTheNetworks
   *
   * @param array<string, string> $computer Server parameters
   * @param array<string, string> $phone
   * @param bool                  $isSame
   *
   * @return void
   */
  #[DataProvider('networks')]
  public function testTheNetworks(array $computer, array $phone, bool $isSame): void
  {
    Request::setTrustedProxies([self::PROXY], Request::HEADER_X_FORWARDED_FOR);
    $computer = $this->request(null, $computer);
    $phone = $this->request(null, $phone);
    $login = $this->manager->start($computer);
    self::assertSame($isSame, $this->manager->isSameNetwork($login, $phone));

    if (!$isSame)
    {
      $this->assertRefused(fn () => $this->approve($login, $phone), 'not on the network');
      self::assertSame(PhoneLogin::STATUS_PENDING, $this->manager->retrieve($login->id)?->status, 'The user can connect his phone to the network.');

      return;
    }
    $this->approve($login, $phone);
    self::assertSame($this->user->getId(), $this->manager->consume($computer));
  }

  /**
   * testTheUserUnlocksAnotherNetwork
   *
   * @return void
   */
  public function testTheUserUnlocksAnotherNetwork(): void
  {
    self::assertTrue($this->manager->isUnlockAllowed());
    $computer = $this->request();
    $login = $this->manager->start($computer);
    $this->approve($login, $this->request(self::OTHER_IP), unlock: true);
    self::assertSame($this->user->getId(), $this->manager->consume($computer));

    $login = $this->manager->start($computer);
    $number = array_values(array_diff($login->choices, [$login->number]))[0];
    $this->assertRefused(fn () => $this->approve($login, $this->request(self::OTHER_IP), $number, unlock: true), 'the number is not the one');
  }

  /**
   * testAnotherNetworkIsNeverUnlocked
   *
   * @return void
   */
  public function testAnotherNetworkIsNeverUnlocked(): void
  {
    $manager = $this->manager(unlockNetwork: false);
    self::assertFalse($manager->isUnlockAllowed());
    $computer = $this->request();
    $login = $manager->start($computer);
    $this->assertRefused(fn () => $this->approve($login, $this->request(self::OTHER_IP), unlock: true, manager: $manager), 'not on the network');
    self::assertNull($manager->consume($computer));

    $this->approve($login, manager: $manager);
    self::assertSame($this->user->getId(), $manager->consume($computer), 'On the network.');
  }

  /**
   * testAWrongNumberOnAnotherNetworkSaysNothing
   *
   * @return void
   */
  public function testAWrongNumberOnAnotherNetworkSaysNothing(): void
  {
    $login = $this->manager->start($this->request());
    $this->assertRefused(fn () => $this->approve($login, $this->request(self::OTHER_IP), 0), 'not on the network');
    self::assertNotNull($this->manager->retrieve($login->id));
  }

  /**
   * testTheUserRefuses
   *
   * @return void
   */
  public function testTheUserRefuses(): void
  {
    $computer = $this->request();
    $login = $this->manager->start($computer);
    $this->manager->refuse($login->id);

    self::assertSame(PhoneLogin::STATUS_REFUSED, $this->manager->current($computer)?->status);
    self::assertNull($this->manager->retrieve($login->id));
    self::assertNull($this->manager->consume($computer));
    $this->assertRefused(fn () => $this->approve($login), 'unknown, expired or already answered');

    $login = $this->manager->start($computer);
    $this->approve($login);
    $this->manager->refuse($login->id);
    self::assertSame($this->user->getId(), $this->manager->consume($computer), 'The first answer is the right one.');
  }

  /**
   * changes
   *
   * @return iterable<string, array{\Closure(PhoneLoginManager, PhoneLogin, Request, MockClock): mixed}>
   */
  public static function changes(): iterable
  {
    yield 'refused' => [static fn (PhoneLoginManager $manager, PhoneLogin $login) => $manager->refuse($login->id)];
    yield 'replaced' => [static fn (PhoneLoginManager $manager, PhoneLogin $login, Request $computer): PhoneLogin => $manager->start($computer)];
    yield 'expired' => [static fn (PhoneLoginManager $manager, PhoneLogin $login, Request $computer, MockClock $clock) => $clock->sleep(120)];
  }

  /**
   * testALoginThatEndsWhileThePasskeyIsChecked
   *
   * @param \Closure(PhoneLoginManager, PhoneLogin, Request, MockClock): mixed $change
   *
   * @return void
   */
  #[DataProvider('changes')]
  public function testALoginThatEndsWhileThePasskeyIsChecked(\Closure $change): void
  {
    $computer = $this->request();
    $login = $this->manager->start($computer);
    $phone = $this->request();
    $response = $this->device->get($this->passkeys->startLogin($phone));
    // Another request, when the passkeys ask for the time
    $clock = new class($this->clock, fn (): mixed => $change($this->manager, $login, $computer, $this->clock)) implements ClockInterface {
      public int $calls = 0;

      public function __construct(private readonly ClockInterface $clock, private readonly \Closure $change)
      {
      }

      public function now(): \DateTimeImmutable
      {
        if (0 === $this->calls++)
        {
          ($this->change)();
        }

        return $this->clock->now();
      }
    };
    $manager = new PhoneLoginManager($this->kit->passkeyManager($clock), new PhoneGuard($this->cache, $this->clock), $this->cache, $this->clock);

    $this->assertRefused(fn () => $manager->approve($phone, $login->id, $login->number, $response), 'meanwhile');
    self::assertGreaterThan(0, $clock->calls);
    self::assertNull($this->manager->consume($computer));
  }

  /**
   * testTheReasonsAreInTheLog
   *
   * @return void
   */
  public function testTheReasonsAreInTheLog(): void
  {
    $login = $this->manager->start($this->request());
    $locked = clone $this->device;
    $locked->userVerified = false;
    $this->assertRefused(fn () => $this->approve($login, device: $locked));
    $this->assertRefused(fn () => $this->approve($login, $this->request(self::OTHER_IP)));
    $this->manager->refuse($login->id);
    $this->assertRefused(fn () => $this->approve($login));

    self::assertCount(4, $this->logger->messages);
    foreach ($this->logger->messages as $message)
    {
      self::assertStringStartsWith('warning: Login with the phone refused: ', $message);
      self::assertStringNotContainsString($login->id, $message);
    }
  }

  /**
   * manager
   *
   * @param int  $lifetime
   * @param bool $unlockNetwork
   *
   * @return PhoneLoginManager
   */
  private function manager(int $lifetime = 120, bool $unlockNetwork = true): PhoneLoginManager
  {
    return new PhoneLoginManager($this->passkeys, new PhoneGuard($this->cache, $this->clock), $this->cache, $this->clock, $lifetime, $unlockNetwork, $this->logger);
  }

  /**
   * approve
   *
   * @param PhoneLogin             $login
   * @param Request|null           $phone   On the network of the computer by default
   * @param int|null               $number  The one of the computer by default
   * @param bool                   $unlock
   * @param PasskeyDevice|null     $device
   * @param PhoneLoginManager|null $manager
   *
   * @return void
   */
  private function approve(PhoneLogin $login, ?Request $phone = null, ?int $number = null, bool $unlock = false, ?PasskeyDevice $device = null, ?PhoneLoginManager $manager = null): void
  {
    $phone ??= $this->request();
    $response = ($device ?? $this->device)->get($this->passkeys->startLogin($phone));
    ($manager ?? $this->manager)->approve($phone, $login->id, $number ?? $login->number, $response, $unlock);
  }

  /**
   * request
   *
   * @param string|null           $ip     Null for no address
   * @param array<string, string> $server
   *
   * @return Request With its own session
   */
  private function request(?string $ip = self::IP, array $server = []): Request
  {
    $request = Request::create(PasskeyDevice::ORIGIN.'/', server: $server + ['REMOTE_ADDR' => $ip ?? '']);
    $request->setSession(new Session(new MockArraySessionStorage()));

    return $request;
  }

  /**
   * assertLimited
   *
   * @param string $ip
   *
   * @return void
   */
  private function assertLimited(string $ip): void
  {
    try
    {
      $this->manager->start($this->request($ip));
    }
    catch (TooManyPhoneLoginsException $exception)
    {
      self::assertStringNotContainsString($ip, $exception->getMessage());

      return;
    }
    self::fail("TooManyPhoneLoginsException expected for {$ip}.");
  }

  /**
   * assertRefused
   *
   * @param \Closure(): mixed $action
   * @param string            $message In the message of the exception, for the log
   *
   * @return InvalidPhoneLoginException
   */
  private function assertRefused(\Closure $action, string $message = ''): InvalidPhoneLoginException
  {
    try
    {
      $action();
    }
    catch (InvalidPhoneLoginException $exception)
    {
      self::assertStringContainsString($message, $exception->getMessage());

      return $exception;
    }
    self::fail('InvalidPhoneLoginException expected.');
  }
}
