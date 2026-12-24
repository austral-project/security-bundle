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

namespace Austral\SecurityBundle\Bridge\Admin;

use Austral\AdminBundle\Dashboard\Action;
use Austral\AdminBundle\Event\DashboardEvent;
use Austral\AdminBundle\Module\ModuleAction;
use Austral\AdminBundle\Module\ModuleRegistry;
use Austral\AdminBundle\Routing\AdminUrlGenerator;
use Austral\AdminBundle\Security\ModuleAccess;

/**
 * Austral Dashboard Listener.
 *
 * Actions of the dashboard, as in 3.1: "Add an administrator" (module of AdminUserAdmin) and "Add a user" (module of
 * UserAdmin), for the users who can create them. The modules are found by their Admin (the application can change
 * their route); a module disabled gives no action.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class DashboardListener
{
  /**
   * The actions by Admin of their module: keyname, translation key, position.
   *
   * @var array<class-string, array{string, string, int}>
   */
  public const array ACTIONS = [
    AdminUserAdmin::class => ['admin-user', 'dashboard.actions.adminUser.entitled', 30],
    UserAdmin::class => ['user', 'dashboard.actions.user.entitled', 40],
  ];

  /**
   * DashboardListener constructor
   *
   * @param ModuleRegistry    $moduleRegistry
   * @param ModuleAccess      $moduleAccess
   * @param AdminUrlGenerator $adminUrls
   */
  public function __construct(
    private readonly ModuleRegistry $moduleRegistry,
    private readonly ModuleAccess $moduleAccess,
    private readonly AdminUrlGenerator $adminUrls,
  ) {
  }

  /**
   * dashboard
   * Listener of austral.admin.dashboard.
   *
   * @param DashboardEvent $event
   *
   * @return void
   */
  public function dashboard(DashboardEvent $event): void
  {
    foreach ($this->moduleRegistry->all() as $definition)
    {
      [$keyname, $entitled, $position] = self::ACTIONS[$definition->getAdminId() ?? ''] ?? [null, '', 0];
      if (null === $keyname || !$this->moduleAccess->isGranted($definition, ModuleAction::CREATE))
      {
        continue;
      }
      $event->addAction(new Action($keyname, $entitled, $this->adminUrls->definition($definition, ModuleAction::CREATE), $definition->getPicto(), [], $position));
    }
  }
}
