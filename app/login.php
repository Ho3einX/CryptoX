<?php
declare(strict_types=1);

require_once __DIR__ . '/../bootstrap.php';

use CryptoX\Config\Database;
use CryptoX\Core\KeyDerivation;
use CryptoX\Core\Utils;

$pdo = Database::connection();
$error = '';
$success = '';

if (isset($_GET['logout'])) {
    $_SESSION = [];

    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(
            session_name(),
            '',
            time() - 42000,
            $params['path'],
            $params['domain'],
            $params['secure'],
            $params['httponly']
        );
    }

    session_destroy();
    Utils::startSecureSession();
    $success = 'You are logged out.';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrfToken = (string)($_POST['csrf_token'] ?? '');
    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');

    if (!Utils::verifyCsrfToken($csrfToken)) {
        $error = 'Invalid CSRF token. Refresh the page and try again.';
    } elseif ($username === '' || $password === '') {
        $error = 'Username and password are required.';
    } else {
        $statement = $pdo->prepare(
            'SELECT id, username, salt, password_hash, password_rounds
             FROM users
             WHERE username = :username
             LIMIT 1'
        );
        $statement->execute([':username' => $username]);
        $user = $statement->fetch();

        if (!$user) {
            $error = 'Invalid credentials.';
        } else {
            $validPassword = KeyDerivation::verifyPassword(
                $password,
                (string)$user['salt'],
                (string)$user['password_hash'],
                (int)$user['password_rounds']
            );

            if (!$validPassword) {
                $error = 'Invalid credentials.';
            } else {
                session_regenerate_id(true);
                $_SESSION['user_id'] = (int)$user['id'];
                $_SESSION['username'] = (string)$user['username'];
                redirect('store.php');
            }
        }
    }
}

$csrfToken = Utils::getCsrfToken();
$isAuthenticated = isset($_SESSION['user_id']);
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Secure Message Vault - Login</title>
    <style>
        body { font-family: "Trebuchet MS", sans-serif; max-width: 760px; margin: 32px auto; line-height: 1.4; padding: 0 12px; }
        .card { border: 1px solid #999; padding: 16px; border-radius: 8px; background: #fafafa; }
        input, button { width: 100%; padding: 10px; margin: 6px 0; box-sizing: border-box; }
        button { cursor: pointer; }
        .error { color: #8f1111; font-weight: bold; }
        .ok { color: #126930; font-weight: bold; }
        nav a { margin-right: 12px; }
        .meta { color: #333; font-size: 0.93rem; }
    </style>
</head>
<body>
    <h1>Secure Message Vault</h1>
    <nav>
        <a href="register.php">Register</a>
        <a href="login.php">Login</a>
        <a href="store.php">Store Message</a>
        <a href="retrieve.php">Retrieve Message</a>
    </nav>
    <div class="card">
        <h2>Login</h2>
        <?php if ($error !== ''): ?>
            <p class="error"><?php echo e($error); ?></p>
        <?php endif; ?>
        <?php if ($success !== ''): ?>
            <p class="ok"><?php echo e($success); ?></p>
        <?php endif; ?>

        <?php if ($isAuthenticated): ?>
            <p class="ok">Signed in as <strong><?php echo e((string)$_SESSION['username']); ?></strong>.</p>
            <p class="meta">
                <a href="store.php">Go to message storage</a> |
                <a href="retrieve.php">Decrypt messages</a> |
                <a href="login.php?logout=1">Logout</a>
            </p>
        <?php else: ?>
            <form method="post" action="login.php">
                <input type="hidden" name="csrf_token" value="<?php echo e($csrfToken); ?>">
                <label for="username">Username</label>
                <input id="username" name="username" required>
                <label for="password">Password</label>
                <input id="password" type="password" name="password" required>
                <button type="submit">Login</button>
            </form>
        <?php endif; ?>
    </div>
</body>
</html>
