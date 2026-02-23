<?php
declare(strict_types=1);

require_once __DIR__ . '/../bootstrap.php';

use CryptoX\Config\Database;
use CryptoX\Core\KeyDerivation;
use CryptoX\Core\Utils;

$pdo = Database::connection();
$error = '';
$success = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrfToken = (string)($_POST['csrf_token'] ?? '');
    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');

    if (!Utils::verifyCsrfToken($csrfToken)) {
        $error = 'Invalid CSRF token. Refresh the page and try again.';
    } elseif ($username === '' || $password === '') {
        $error = 'Username and password are required.';
    } elseif (strlen($username) < 3 || strlen($username) > 40) {
        $error = 'Username must be between 3 and 40 characters.';
    } elseif (strlen($password) < 10) {
        $error = 'Password must be at least 10 characters.';
    } else {
        $salt = KeyDerivation::generateSalt(16);
        $rounds = 900;
        $passwordHash = KeyDerivation::derivePasswordHash($password, $salt, $rounds);

        try {
            $statement = $pdo->prepare(
                'INSERT INTO users (username, salt, password_hash, password_rounds)
                 VALUES (:username, :salt, :password_hash, :password_rounds)'
            );
            $statement->execute([
                ':username' => $username,
                ':salt' => $salt,
                ':password_hash' => $passwordHash,
                ':password_rounds' => $rounds,
            ]);

            $success = 'Registration successful. You can now log in.';
        } catch (\PDOException $exception) {
            $message = strtolower($exception->getMessage());
            if ((int)$exception->getCode() === 23000 || strpos($message, 'unique') !== false) {
                $error = 'That username is already taken.';
            } else {
                $error = 'Database error while creating account.';
            }
        }
    }
}

$csrfToken = Utils::getCsrfToken();
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Secure Message Vault - Register</title>
    <style>
        body { font-family: "Trebuchet MS", sans-serif; max-width: 760px; margin: 32px auto; line-height: 1.4; padding: 0 12px; }
        .card { border: 1px solid #999; padding: 16px; border-radius: 8px; background: #fafafa; }
        input, button { width: 100%; padding: 10px; margin: 6px 0; box-sizing: border-box; }
        button { cursor: pointer; }
        .error { color: #8f1111; font-weight: bold; }
        .ok { color: #126930; font-weight: bold; }
        .note { font-size: 0.93rem; color: #333; }
        nav a { margin-right: 12px; }
    </style>
</head>
<body>
    <h1>Secure Message Vault</h1>
    <p class="note"><strong>Educational warning:</strong> this project uses custom cryptography and is intentionally non-production.</p>
    <nav>
        <a href="register.php">Register</a>
        <a href="login.php">Login</a>
        <a href="store.php">Store Message</a>
        <a href="retrieve.php">Retrieve Message</a>
    </nav>
    <div class="card">
        <h2>Create Account</h2>
        <?php if ($error !== ''): ?>
            <p class="error"><?php echo e($error); ?></p>
        <?php endif; ?>
        <?php if ($success !== ''): ?>
            <p class="ok"><?php echo e($success); ?></p>
        <?php endif; ?>
        <form method="post" action="register.php">
            <input type="hidden" name="csrf_token" value="<?php echo e($csrfToken); ?>">
            <label for="username">Username</label>
            <input id="username" name="username" required minlength="3" maxlength="40">
            <label for="password">Password</label>
            <input id="password" type="password" name="password" required minlength="10">
            <button type="submit">Register</button>
        </form>
    </div>
</body>
</html>
