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

use Austral\AdminBundle\Module\ModuleFactory;
use Austral\AdminBundle\Page\FormPage;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\DomCrawler\Field\FileFormField;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;

/**
 * The module "account" (AccountAdmin), the form of "my account": its routes need its roles, every query is restricted
 * to the user of the session, whatever his roles, and the current password is needed only to change the password.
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
    foreach (['firstname', 'lastname', 'username', 'email', 'language', 'interfaceTheme', 'currentPassword', 'avatar', 'avatarColor'] as $field)
    {
      self::assertCount(1, $crawler->filter("[name=\"form[{$field}]\"]"), $field);
    }
    self::assertCount(1, $crawler->filter('[name="form[plainPassword][first]"]'));
    self::assertCount(0, $crawler->filter('[name="form[typeUser]"]'), 'The type is not in my account.');
    self::assertCount(0, $crawler->filter('[name^="form[groups]"]'));
    self::assertCount(0, $crawler->filter('[name="form[isActive]"]'));
  }

  public function testTheColorOfTheAvatarIsSavedWithoutTheCurrentPassword(): void
  {
    $this->login('root');
    $root = $this->findUser('root');
    $url = "/austral-admin/account/{$root->getId()}/edit";
    foreach (['#1C9152' => '#1C9152', '' => null] as $value => $expected)
    {
      $crawler = $this->client->request('GET', $url);
      $this->client->submit($crawler->filter('form[name="form"]')->form(['form[avatarColor]' => $value]));
      self::assertResponseRedirects();
      $this->doctrine()->clear();
      self::assertSame($expected, $this->findUser('root')->getAvatarColor());
    }
  }

  public function testAnotherValueThanAColorIsRefused(): void
  {
    $this->login('root');
    $root = $this->findUser('root')->setAvatarColor('#1c9152');
    $this->doctrine()->flush();
    $crawler = $this->client->request('GET', "/austral-admin/account/{$root->getId()}/edit");
    $this->client->submit($crawler->filter('form[name="form"]')->form(['form[avatarColor]' => 'red;}']));

    self::assertFalse($this->client->getResponse()->isRedirection(), 'The form is shown again.');
    $this->doctrine()->clear();
    self::assertSame('#1c9152', $this->findUser('root')->getAvatarColor());
  }

  public function testThePictureOfTheAvatarIsSavedThenDeleted(): void
  {
    $this->login('root');
    $root = $this->findUser('root');
    $url = "/austral-admin/account/{$root->getId()}/edit";
    $file = tempnam(sys_get_temp_dir(), 'avatar').'.png';
    $image = imagecreatetruecolor(200, 200);
    self::assertNotFalse($image);
    imagepng($image, $file);
    try
    {
      $form = $this->client->request('GET', $url)->filter('form[name="form"]')->form();
      $field = $form['form[avatar]'];
      self::assertInstanceOf(FileFormField::class, $field);
      $field->upload($file);
      $this->client->submit($form);
      self::assertResponseRedirects();
      $this->doctrine()->clear();
      self::assertStringEndsWith('.png', (string) $this->findUser('root')->getAvatar());

      $crawler = $this->client->request('GET', $url);
      $this->client->submit($crawler->filter('form[name="form"]')->form(['form[avatarDeleteFile]' => '1']));
      self::assertResponseRedirects();
      $this->doctrine()->clear();
      self::assertNull($this->findUser('root')->getAvatar());
    }
    finally
    {
      unlink($file);
      // The files of the kernel of the tests: the bundle has no folder public
      new Filesystem()->remove(\dirname(__DIR__, 3).'/public');
    }
  }

  public function testTheAccountIsSavedWithoutTheCurrentPasswordWhenThePasswordIsKept(): void
  {
    $this->login('root');
    $root = $this->findUser('root');
    $password = $root->getPassword();
    $crawler = $this->client->request('GET', "/austral-admin/account/{$root->getId()}/edit");
    $this->client->submit($crawler->filter('form[name="form"]')->form(['form[firstname]' => 'Jane']));
    self::assertResponseRedirects();
    $this->doctrine()->clear();
    $root = $this->findUser('root');
    self::assertSame('Jane', $root->getFirstname());
    self::assertSame($password, $root->getPassword(), 'The password is kept.');
  }

  /**
   * loginChanges
   *
   * @return iterable<string, array{array<string, mixed>}>
   */
  public static function loginChanges(): iterable
  {
    $password = ['first' => 'NewSecret1', 'second' => 'NewSecret1'];

    yield 'the email' => [['email' => 'other@austral.dev']];
    yield 'the password' => [['plainPassword' => $password]];
    yield 'an empty current password' => [['email' => 'other@austral.dev', 'plainPassword' => $password, 'currentPassword' => '']];
  }

  /**
   * testAPartialFormDoesNotChangeTheLoginWithoutTheCurrentPassword
   *
   * @param array<string, mixed> $values
   *
   * @return void
   */
  #[DataProvider('loginChanges')]
  public function testAPartialFormDoesNotChangeTheLoginWithoutTheCurrentPassword(array $values): void
  {
    $password = $this->findUser('root')->getPassword();
    try
    {
      if (!$this->submitPartialForm($values))
      {
        self::assertArrayHasKey('currentPassword', $values, 'Only a field that is sent is validated.');
      }
      else
      {
        self::fail('The current password is needed.');
      }
    }
    catch (AccessDeniedException $exception)
    {
      self::assertStringContainsString('current password', $exception->getMessage());
    }

    $this->doctrine()->clear();
    $root = $this->findUser('root');
    self::assertSame('root@austral.dev', $root->getEmail());
    self::assertSame($password, $root->getPassword());
  }

  /**
   * testAPartialFormSavesTheOtherFields
   *
   * @return void
   */
  public function testAPartialFormSavesTheOtherFields(): void
  {
    self::assertTrue($this->submitPartialForm(['firstname' => 'Jane']));
    self::assertTrue($this->submitPartialForm(['email' => 'other@austral.dev', 'currentPassword' => 'secret']));

    $this->doctrine()->clear();
    $root = $this->findUser('root');
    self::assertSame('Jane', $root->getFirstname());
    self::assertSame('other@austral.dev', $root->getEmail(), 'With the current password.');
  }

  /**
   * submitPartialForm
   * The form of the account of root as mcp-bundle sends it: PATCH, with some of its fields only.
   *
   * @param array<string, mixed> $values
   *
   * @return bool False when the form is not valid: nothing is saved
   */
  private function submitPartialForm(array $values): bool
  {
    $root = $this->findUser('root');
    $tokenStorage = static::getContainer()->get('security.token_storage');
    self::assertInstanceOf(TokenStorageInterface::class, $tokenStorage);
    $tokenStorage->setToken(new UsernamePasswordToken($root, 'austral_admin', $root->getRoles()));
    $formPage = static::getContainer()->get(FormPage::class);
    self::assertInstanceOf(FormPage::class, $formPage);
    $factory = static::getContainer()->get(ModuleFactory::class);
    self::assertInstanceOf(ModuleFactory::class, $factory);
    $module = $factory->create('account');
    $request = Request::create('/', 'PATCH');

    $form = $formPage->createForm($module, $request, $root, false, ['method' => 'PATCH', 'csrf_protection' => false]);
    $form->submit($values, false);
    if (!$form->isValid())
    {
      return false;
    }
    $formPage->save($module, $request, $form, $root);

    return true;
  }

  public function testTheCurrentPasswordIsNeededToChangeThePassword(): void
  {
    $this->login('root');
    $root = $this->findUser('root');
    $password = $root->getPassword();
    $url = "/austral-admin/account/{$root->getId()}/edit";
    $newPassword = ['form[plainPassword][first]' => 'NewSecret1', 'form[plainPassword][second]' => 'NewSecret1'];

    foreach (['' => 'empty', 'wrong' => 'wrong'] as $currentPassword => $case)
    {
      $crawler = $this->client->request('GET', $url);
      $this->client->submit($crawler->filter('form[name="form"]')->form($newPassword + ['form[currentPassword]' => (string) $currentPassword]));
      self::assertResponseStatusCodeSame(422, "Current password {$case}.");
      $this->doctrine()->clear();
      self::assertSame($password, $this->findUser('root')->getPassword(), "Current password {$case}: the password is kept.");
    }

    $crawler = $this->client->request('GET', $url);
    $this->client->submit($crawler->filter('form[name="form"]')->form($newPassword + ['form[currentPassword]' => 'secret']));
    self::assertResponseRedirects();
    $this->doctrine()->clear();
    self::assertNotSame($password, $this->findUser('root')->getPassword(), 'The password is changed.');
  }
}
