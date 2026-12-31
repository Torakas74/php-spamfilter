<?php
declare(strict_types=1);
// Shared parts of the web tests: a user account with second factor, and the sign-in.
require_once '/app/src/bootstrap.php';

use App\Config\Database as DB;
use App\Security\Crypto;
use App\Security\Totp;
use App\Security\Users;

/** @return array{id:int,secret:string} */
function makeUser(string $name, string $password): array
{
    $id = (int) (Users::findByName($name)['id'] ?? Users::create($name, ''));
    Users::setPassword($id, $password);
    $secret = Totp::generateSecret();
    DB::execute('UPDATE users SET totp_enabled = 1, totp_secret_enc = ?, totp_last_step = 0 WHERE id = ?', [Crypto::encrypt($secret, 'totp'), $id]);

    return ['id' => $id, 'secret' => $secret];
}

/** @param callable(string,?array=):array{csrf:string} $http */
function signInAs(callable $http, string $name, string $password, string $secret): void
{
    $http('logout.php');
    $p = $http('login.php');
    $p = $http('login.php', ['_csrf' => $p['csrf'], 'action' => 'login', 'username' => $name, 'password' => $password]);
    $http('login.php', ['_csrf' => $p['csrf'], 'action' => 'totp', 'code' => Totp::codeAt($secret, time())]);
}
