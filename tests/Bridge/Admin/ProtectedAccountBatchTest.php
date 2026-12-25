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

namespace Austral\SecurityBundle\Tests\Bridge\Admin;

use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\Tests\Fixtures\Entity\User;

/**
 * The batch actions on the account of a user who has a role the editor does not have ("power"): skipped, the other
 * accounts of the selection are processed.
 */
final class ProtectedAccountBatchTest extends AdminWebTestCase
{
  private const string USERS = '/austral-admin/security/admin-users';

  protected static function editorRoles(): array
  {
    return ['ROLE_SECURITY', 'ROLE_SECURITY_ADMIN_USERS', 'ROLE_SECURITY_ADMIN_USERS_CHANGE', 'ROLE_SECURITY_ADMIN_USERS_DELETE'];
  }

  protected static function adminConfig(): array
  {
    return ['batch_actions' => true];
  }

  protected function setUp(): void
  {
    parent::setUp();
    $this->user('power', UserInterface::USER_TYPE_ADMIN)->addSecurityRole($this->role('ROLE_SECURITY_USERS_DELETE'));
    $this->user('simple', UserInterface::USER_TYPE_ADMIN);
    $this->doctrine()->flush();
  }

  /**
   * testTheProtectedAccountsAreSkipped
   *
   * @return void
   */
  public function testTheProtectedAccountsAreSkipped(): void
  {
    $this->login('editor');
    $simple = $this->findUser('simple')->getId();
    $ids = [$this->findUser('power')->getId(), $simple, $this->findUser('editor')->getId()];
    $token = $this->csrfToken();

    foreach ([['action' => 'change.isActive', 'value' => '0'], ['action' => 'delete']] as $data)
    {
      $this->client->request('POST', self::USERS.'/batch', ['_token' => $token, 'ids' => $ids] + $data, [], ['HTTP_ACCEPT' => 'application/json']);
      self::assertResponseIsSuccessful();
      $response = json_decode((string) $this->client->getResponse()->getContent(), true, 512, \JSON_THROW_ON_ERROR);
      self::assertSame([1, 2], [$response['count'], $response['skipped']], $data['action']);
      $this->doctrine()->clear();
      self::assertTrue($this->findUser('power')->getIsActive(), $data['action']);
      self::assertTrue($this->findUser('editor')->getIsActive(), $data['action']);
      self::assertNotTrue($this->doctrine()->getRepository(User::class)->find($simple)?->getIsActive(), $data['action']);
    }
    self::assertNull($this->doctrine()->getRepository(User::class)->find($simple));
  }
}
