<?php
declare(strict_types=1);

require_once __DIR__ . '/../bootstrap.php';

use CryptoX\Config\Database;
use CryptoX\Core\Cipher;
use CryptoX\Core\Integrity;
use CryptoX\Core\KeyDerivation;
use CryptoX\Core\Utils;

if (!isset($_SESSION['user_id'])) {
    redirect('login.php');
}

$pdo = Database::connection();
$userId = (int)$_SESSION['user_id'];
$error = '';
$success = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrfToken = (string)($_POST['csrf_token'] ?? '');
    $title = trim((string)($_POST['title'] ?? ''));
    $message = (string)($_POST['message'] ?? '');
    $password = (string)($_POST['password'] ?? '');

    if (!Utils::verifyCsrfToken($csrfToken)) {
        $error = 'Invalid CSRF token. Refresh the page and try again.';
    } elseif ($title === '' || $message === '' || $password === '') {
        $error = 'Title, message, and password are required.';
    } elseif (strlen($title) > 120) {
        $error = 'Title must be at most 120 characters.';
    } elseif (strlen($message) > 10000) {
        $error = 'Message is too long (max 10,000 chars).';
    } else {
        $userStatement = $pdo->prepare(
            'SELECT salt, password_hash, password_rounds
             FROM users
             WHERE id = :id
             LIMIT 1'
        );
        $userStatement->execute([':id' => $userId]);
        $user = $userStatement->fetch();

        if (!$user) {
            $error = 'Session user not found. Please log in again.';
        } else {
            $verified = KeyDerivation::verifyPassword(
                $password,
                (string)$user['salt'],
                (string)$user['password_hash'],
                (int)$user['password_rounds']
            );

            if (!$verified) {
                $error = 'Password verification failed.';
            } else {
                $key = KeyDerivation::deriveEncryptionKey(
                    $password,
                    (string)$user['salt'],
                    'vault-message-key',
                    32,
                    260
                );

                $cipher = new Cipher();
                $encrypted = $cipher->encrypt($message, $key);
                $tag = Integrity::generateTag($encrypted['ciphertext'], $encrypted['iv'], $key);

                $insert = $pdo->prepare(
                    'INSERT INTO messages (user_id, title, iv_hex, ciphertext_hex, tag_hex)
                     VALUES (:user_id, :title, :iv_hex, :ciphertext_hex, :tag_hex)'
                );
                $insert->execute([
                    ':user_id' => $userId,
                    ':title' => $title,
                    ':iv_hex' => $encrypted['iv'],
                    ':ciphertext_hex' => $encrypted['ciphertext'],
                    ':tag_hex' => $tag,
                ]);

                $success = 'Message encrypted and saved.';
            }
        }
    }
}

$messagesStatement = $pdo->prepare(
    'SELECT id, title, created_at
     FROM messages
     WHERE user_id = :user_id
     ORDER BY id DESC
     LIMIT 20'
);
$messagesStatement->execute([':user_id' => $userId]);
$messages = $messagesStatement->fetchAll();

$csrfToken = Utils::getCsrfToken();
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Secure Message Vault - Store</title>
    <style>
        body { font-family: "Trebuchet MS", sans-serif; max-width: 900px; margin: 32px auto; line-height: 1.4; padding: 0 12px; }
        .grid { display: grid; gap: 16px; grid-template-columns: 1fr; }
        .card { border: 1px solid #999; padding: 16px; border-radius: 8px; background: #fafafa; }
        input, textarea, button { width: 100%; padding: 10px; margin: 6px 0; box-sizing: border-box; }
        textarea { min-height: 150px; }
        button { cursor: pointer; }
        .error { color: #8f1111; font-weight: bold; }
        .ok { color: #126930; font-weight: bold; }
        nav a { margin-right: 12px; }
        table { width: 100%; border-collapse: collapse; }
        th, td { border: 1px solid #bbb; padding: 8px; text-align: left; }
        @media (min-width: 900px) { .grid { grid-template-columns: 1fr 1fr; } }
    </style>
</head>
<body>
    <h1>Secure Message Vault</h1>
    <p>Logged in as <strong><?php echo e((string)$_SESSION['username']); ?></strong></p>
    <nav>
        <a href="register.php">Register</a>
        <a href="login.php">Login</a>
        <a href="retrieve.php">Retrieve Message</a>
        <a href="login.php?logout=1">Logout</a>
    </nav>

    <div class="grid">
        <section class="card">
            <h2>Store Secret Message</h2>
            <?php if ($error !== ''): ?>
                <p class="error"><?php echo e($error); ?></p>
            <?php endif; ?>
            <?php if ($success !== ''): ?>
                <p class="ok"><?php echo e($success); ?></p>
            <?php endif; ?>
            <form method="post" action="store.php">
                <input type="hidden" name="csrf_token" value="<?php echo e($csrfToken); ?>">

                <label for="title">Title</label>
                <input id="title" name="title" maxlength="120" required>

                <label for="message">Message</label>
                <textarea id="message" name="message" required></textarea>

                <label for="password">Account Password (used to derive key)</label>
                <input id="password" type="password" name="password" required>

                <button type="submit">Encrypt + Save</button>
            </form>
        </section>

        <section class="card">
            <h2>Your Latest Encrypted Entries</h2>
            <?php if (!$messages): ?>
                <p>No messages stored yet.</p>
            <?php else: ?>
                <table>
                    <thead>
                        <tr>
                            <th>ID</th>
                            <th>Title</th>
                            <th>Created</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($messages as $entry): ?>
                            <tr>
                                <td><?php echo e((string)$entry['id']); ?></td>
                                <td><?php echo e((string)$entry['title']); ?></td>
                                <td><?php echo e((string)$entry['created_at']); ?></td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            <?php endif; ?>
        </section>
    </div>
</body>
</html>
