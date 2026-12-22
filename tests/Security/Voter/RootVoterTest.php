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

namespace Austral\SecurityBundle\Tests\Security\Voter;

use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\Security\Voter\RootVoter;
use Austral\SecurityBundle\Tests\Fixtures\Entity\User;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Scheb\TwoFactorBundle\Security\Authentication\Token\TwoFactorToken;
use Symfony\Component\Security\Core\Authentication\AuthenticationTrustResolver;
use Symfony\Component\Security\Core\Authentication\Token\NullToken;
use Symfony\Component\Security\Core\Authentication\Token\RememberMeToken;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\Authorization\AccessDecisionManager;
use Symfony\Component\Security\Core\Authorization\Voter\AuthenticatedVoter;
use Symfony\Component\Security\Core\Authorization\Voter\RoleVoter;
use Symfony\Component\Security\Core\Authorization\Voter\Vote;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;

final class RootVoterTest extends TestCase
{
  public function testRootHasAllTheRights(): void
  {
    $root = new User()->setTypeUser(UserInterface::USER_TYPE_ROOT);
    $token = new UsernamePasswordToken($root, 'austral_admin', $root->getRoles());
    $vote = new Vote();

    self::assertSame(VoterInterface::ACCESS_GRANTED, new RootVoter()->vote($token, null, ['ROLE_ANYTHING'], $vote));
    self::assertSame(['The user is root.'], $vote->reasons);

    $decisionManager = new AccessDecisionManager([new RootVoter(), new RoleVoter()]);
    self::assertTrue($decisionManager->decide($token, ['ROLE_ANYTHING']));
    self::assertTrue($decisionManager->decide($token, ['edit'], new \stdClass()));
  }

  public function testTheOtherUsersAreLeftToTheOtherVoters(): void
  {
    $admin = new User()->setTypeUser(UserInterface::USER_TYPE_ADMIN);
    $token = new UsernamePasswordToken($admin, 'austral_admin', $admin->getRoles());

    self::assertSame(VoterInterface::ACCESS_ABSTAIN, new RootVoter()->vote($token, null, ['ROLE_ANYTHING']));
    self::assertSame(VoterInterface::ACCESS_ABSTAIN, new RootVoter()->vote(new NullToken(), null, ['ROLE_ANYTHING']));

    $decisionManager = new AccessDecisionManager([new RootVoter(), new RoleVoter()]);
    self::assertFalse($decisionManager->decide($token, ['ROLE_ANYTHING']));
    self::assertTrue($decisionManager->decide($token, [UserInterface::ROLE_ADMIN_ACCESS]));
  }

  /**
   * testRootHasNoRightBeforeTheTwoFactorCode
   * Between the password and the code, the token already gives the root user.
   *
   * @return void
   */
  public function testRootHasNoRightBeforeTheTwoFactorCode(): void
  {
    $root = new User()->setTypeUser(UserInterface::USER_TYPE_ROOT);
    $token = new TwoFactorToken(new UsernamePasswordToken($root, 'austral_admin', $root->getRoles()), null, 'austral_admin', ['austral']);
    self::assertSame($root, $token->getUser());

    $decisionManager = new AccessDecisionManager([new RootVoter(), new RoleVoter()]);
    foreach (['ROLE_ANYTHING', UserInterface::ROLE_ADMIN_ACCESS, UserInterface::ROLE_ROOT, 'edit', AuthenticatedVoter::IS_AUTHENTICATED_FULLY] as $attribute)
    {
      self::assertSame(VoterInterface::ACCESS_ABSTAIN, new RootVoter()->vote($token, null, [$attribute]), $attribute);
      self::assertFalse($decisionManager->decide($token, [$attribute]), $attribute);
    }
  }

  /**
   * authenticationAttributes
   *
   * @return iterable<string, array{string}>
   */
  public static function authenticationAttributes(): iterable
  {
    foreach ([
      AuthenticatedVoter::IS_AUTHENTICATED,
      AuthenticatedVoter::IS_AUTHENTICATED_FULLY,
      AuthenticatedVoter::IS_AUTHENTICATED_REMEMBERED,
      AuthenticatedVoter::IS_REMEMBERED,
      AuthenticatedVoter::IS_IMPERSONATOR,
      AuthenticatedVoter::PUBLIC_ACCESS,
      'IS_AUTHENTICATED_2FA_IN_PROGRESS',
    ] as $attribute)
    {
      yield $attribute => [$attribute];
    }
  }

  /**
   * testHowRootLoggedInIsLeftToTheVotersOfSymfony
   *
   * @param string $attribute
   *
   * @return void
   */
  #[DataProvider('authenticationAttributes')]
  public function testHowRootLoggedInIsLeftToTheVotersOfSymfony(string $attribute): void
  {
    $root = new User()->setTypeUser(UserInterface::USER_TYPE_ROOT);
    $token = new UsernamePasswordToken($root, 'austral_admin', $root->getRoles());
    $vote = new Vote();

    self::assertSame(VoterInterface::ACCESS_ABSTAIN, new RootVoter()->vote($token, null, [$attribute], $vote));
    self::assertSame([], $vote->reasons);
    self::assertSame(VoterInterface::ACCESS_GRANTED, new RootVoter()->vote($token, null, [$attribute, 'ROLE_ANYTHING']), 'A right among the attributes.');
  }

  /**
   * testARememberedRootIsNotFullyAuthenticated
   *
   * @return void
   */
  public function testARememberedRootIsNotFullyAuthenticated(): void
  {
    $root = new User()->setTypeUser(UserInterface::USER_TYPE_ROOT);
    $decisionManager = new AccessDecisionManager([new RootVoter(), new AuthenticatedVoter(new AuthenticationTrustResolver())]);
    $token = new RememberMeToken($root, 'austral_admin');

    self::assertFalse($decisionManager->decide($token, [AuthenticatedVoter::IS_AUTHENTICATED_FULLY]));
    self::assertTrue($decisionManager->decide($token, [AuthenticatedVoter::IS_REMEMBERED]));
    self::assertTrue($decisionManager->decide($token, [AuthenticatedVoter::PUBLIC_ACCESS]));
    self::assertTrue($decisionManager->decide($token, ['ROLE_ANYTHING']));
    self::assertTrue($decisionManager->decide(new UsernamePasswordToken($root, 'austral_admin', $root->getRoles()), [AuthenticatedVoter::IS_AUTHENTICATED_FULLY]));
  }
}
