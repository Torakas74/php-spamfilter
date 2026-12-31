<?php

declare(strict_types=1);

namespace App\Config;

use PDO;
use PDOStatement;

/** PDO that adds the table prefix to every query. */
final class PrefixedPdo extends PDO
{
    /** @param array<int,mixed> $options */
    public function __construct(string $dsn, ?string $user, ?string $password, array $options, private readonly string $prefix)
    {
        parent::__construct($dsn, $user, $password, $options);
    }

    public function prepare(string $query, array $options = []): PDOStatement|false
    {
        return parent::prepare(TablePrefix::apply($query, $this->prefix), $options);
    }

    public function exec(string $statement): int|false
    {
        return parent::exec(TablePrefix::apply($statement, $this->prefix));
    }

    public function query(string $query, ?int $fetchMode = null, mixed ...$fetchModeArgs): PDOStatement|false
    {
        $query = TablePrefix::apply($query, $this->prefix);

        return $fetchMode === null ? parent::query($query) : parent::query($query, $fetchMode, ...$fetchModeArgs);
    }
}
