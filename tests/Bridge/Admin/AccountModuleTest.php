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

/**
 * The module "account" (AccountAdmin), the form of "my account": its routes need its roles, and every query is
 * restricted to the user of the session, whatever his roles.
 */
final class AccountModuleTest extends AdminWebTestCase
{
  public function testTheRoutesOfTheModuleNeedItsRoles(): void
  {
    $this->login('editor');
    $this->client->request('GET', '/austral-admin/account');
    self::assertResponseStatusCodeSame(403);
    $editor = $this->findUser('editor');
    $this->client->request('GET', "/austral-admin/account/{$editor->getId()}/edit");
    self::assertResponseStatusCodeSame(403);
  }

  public function testTheModuleShowsTheUserOfTheSessionOnly(): void
  {
    $this->login('root');
    $crawler = $this->client->request('GET', '/austral-admin/account');
    self::assertResponseIsSuccessful();
    $list = $crawler->filter('tbody')->text();
    self::assertStringContainsString('root@austral.dev', $list);
    self::assertStringNotContainsString('admin@austral.dev', $list);

    $admin = $this->findUser('admin');
    $this->client->request('GET', "/austral-admin/account/{$admin->getId()}/edit");
    self::assertResponseStatusCodeSame(404, 'Another account is never reached.');
  }

  public function testTheFormHasTheFieldsOfMyAccountOnly(): void
  {
    $this->login('root');
    $root = $this->findUser('root');
    $crawler = $this->client->request('GET', "/austral-admin/account/{$root->getId()}/edit");
    self::assertResponseIsSuccessful();
    foreach (['firstname', 'lastname', 'username', 'email', 'language', 'interfaceTheme', 'currentPassword'] as $field)
    {
      self::assertCount(1, $crawler->filter("[name=\"form[{$field}]\"]"), $field);
    }
    self::assertCount(1, $crawler->filter('[name="form[plainPassword][first]"]'));
    self::assertCount(0, $crawler->filter('[name="form[typeUser]"]'), 'The type is not in my account.');
    self::assertCount(0, $crawler->filter('[name^="form[groups]"]'));
    self::assertCount(0, $crawler->filter('[name="form[isActive]"]'));
  }

  public function testTheCurrentPasswordIsNeededToSave(): void
  {
    $this->login('root');
    $root = $this->findUser('root');
    $url = "/austral-admin/account/{$root->getId()}/edit";
    $crawler = $this->client->request('GET', $url);
    $this->client->submit($crawler->filter('form[name="form"]')->form(['form[firstname]' => 'Jane', 'form[currentPassword]' => 'wrong']));
    self::assertResponseStatusCodeSame(422);

    $crawler = $this->client->request('GET', $url);
    $this->client->submit($crawler->filter('form[name="form"]')->form(['form[firstname]' => 'Jane', 'form[currentPassword]' => 'secret']));
    self::assertResponseRedirects();
    $this->doctrine()->clear();
    self::assertSame('Jane', $this->findUser('root')->getFirstname());
  }
}
