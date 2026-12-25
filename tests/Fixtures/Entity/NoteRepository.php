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

namespace Austral\SecurityBundle\Tests\Fixtures\Entity;

use Austral\EntityBundle\Repository\EntityRepository;

/**
 * Repository of the entities Note and Ticket.
 *
 * @extends EntityRepository<object>
 */
class NoteRepository extends EntityRepository
{
}
