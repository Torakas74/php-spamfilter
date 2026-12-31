<?php

declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';

use App\Security\Auth;
use App\Support\Request;

Auth::startSession();
Auth::logout();
Request::redirect('login.php');
