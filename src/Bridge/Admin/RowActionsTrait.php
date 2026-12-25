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

use Austral\AdminBundle\Module\ModuleAction;
use Austral\Contracts\Action\Action;
use Austral\ListBundle\Mapper\ListMapper;

/**
 * Austral Row Actions Trait.
 *
 * The actions "duplicate" and "delete" of a list, shown only for the rows the user can change. The actions themselves are
 * checked again by the Admin (AdminEvents::DELETE_BEFORE and DUPLICATE).
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
trait RowActionsTrait
{
  /**
   * restrictRowActions
   * The order of the actions is kept.
   *
   * @param ListMapper                                                $mapper
   * @param \Closure(object|array<array-key, mixed>|null $item): bool $granted
   *
   * @return void
   */
  protected function restrictRowActions(ListMapper $mapper, \Closure $granted): void
  {
    $rowActions = $mapper->getRowActions();
    foreach ($rowActions as $action)
    {
      $mapper->removeRowAction($action->getName());
    }
    foreach ($rowActions as $action)
    {
      if (\in_array($action->getName(), [ModuleAction::DUPLICATE, ModuleAction::DELETE], true))
      {
        $default = $action;
        $action = new Action($default->getName(), ['granted' => static fn (object|array|null $item = null): bool => $default->isGranted($item) && $granted($item)] + $default->getOptions());
      }
      $mapper->addRowAction($action);
    }
  }
}
