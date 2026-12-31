<?php

declare(strict_types=1);

// Outputs database/schema.sql with the table prefix (for run.sh).
require __DIR__ . '/../../src/Config/TablePrefix.php';

echo \App\Config\TablePrefix::apply((string) file_get_contents(__DIR__ . '/../../database/schema.sql'), $argv[1] ?? '');
