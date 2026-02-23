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
$decryptedMessage = '';
$selectedMessageId = 0;

$messagesStatement = $pdo->prepare(
    'SELECT id, title, created_at
     FROM messages
     WHERE user_id = :user_id
     ORDER BY id DESC'
);
$messagesStatement->execute([':user_id' => $userId]);
$messages = $messagesStatement->fetchAll();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrfToken = (string)($_POST['csrf_token'] ?? '');
    $selectedMessageId = (int)($_POST['message_id'] ?? 0);
    $password = (string)($_POST['password'] ?? '');

    if (!Utils::verifyCsrfToken($csrfToken)) {
        $error = 'Invalid CSRF token. Refresh the page and try again.';
    } elseif ($selectedMessageId <= 0 || $password === '') {
        $error = 'Select a message and enter your password.';
    } else {
        $messageStatement = $pdo->prepare(
            'SELECT id, title, iv_hex, ciphertext_hex, tag_hex
             FROM messages
             WHERE id = :id AND user_id = :user_id
             LIMIT 1'
        );
        $messageStatement->execute([
            ':id' => $selectedMessageId,
            ':user_id' => $userId,
        ]);
        $messageRecord = $messageStatement->fetch();

        if (!$messageRecord) {
            $error = 'Message not found for this user.';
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
                $error = 'User record not found.';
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

                    $validTag = Integrity::validateTag(
                        (string)$messageRecord['ciphertext_hex'],
                        (string)$messageRecord['iv_hex'],
                        $key,
                        (string)$messageRecord['tag_hex']
                    );

                    if (!$validTag) {
                        $error = 'Integrity verification failed. Message may be tampered.';
                    } else {
                        try {
                            $cipher = new Cipher();
                            $decryptedMessage = $cipher->decrypt(
                                (string)$messageRecord['ciphertext_hex'],
                                $key,
                                (string)$messageRecord['iv_hex']
                            );
                        } catch (\RuntimeException $exception) {
                            $error = 'Decryption failed: ' . $exception->getMessage();
                        }
                    }
                }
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
    <title>Secure Message Vault - Retrieve</title>
    <style>
        body { font-family: "Trebuchet MS", sans-serif; max-width: 900px; margin: 32px auto; line-height: 1.4; padding: 0 12px; }
        .grid { display: grid; gap: 16px; grid-template-columns: 1fr; }
        .card { border: 1px solid #999; padding: 16px; border-radius: 8px; background: #fafafa; }
        input, select, textarea, button { width: 100%; padding: 10px; margin: 6px 0; box-sizing: border-box; }
        textarea { min-height: 180px; }
        button { cursor: pointer; }
        .error { color: #8f1111; font-weight: bold; }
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
        <a href="store.php">Store Message</a>
        <a href="retrieve.php">Retrieve Message</a>
        <a href="login.php?logout=1">Logout</a>
    </nav>

    <div class="grid">
        <section class="card">
            <h2>Decrypt a Message</h2>
            <?php if ($error !== ''): ?>
                <p class="error"><?php echo e($error); ?></p>
            <?php endif; ?>
            <form method="post" action="retrieve.php">
                <input type="hidden" name="csrf_token" value="<?php echo e($csrfToken); ?>">

                <label for="message_id">Encrypted Message</label>
                <select id="message_id" name="message_id" required>
                    <option value="">Select a message</option>
                    <?php foreach ($messages as $entry): ?>
                        <?php $id = (int)$entry['id']; ?>
                        <option value="<?php echo e((string)$id); ?>" <?php echo $id === $selectedMessageId ? 'selected' : ''; ?>>
                            #<?php echo e((string)$entry['id']); ?> - <?php echo e((string)$entry['title']); ?> (<?php echo e((string)$entry['created_at']); ?>)
                        </option>
                    <?php endforeach; ?>
                </select>

                <label for="password">Account Password (for key derivation)</label>
                <input id="password" type="password" name="password" required>

                <button type="submit">Validate + Decrypt</button>
            </form>
        </section>

        <section class="card">
            <h2>Plaintext Output</h2>
            <?php if ($decryptedMessage === ''): ?>
                <p>No decrypted message yet.</p>
            <?php else: ?>
                <textarea readonly><?php echo e($decryptedMessage); ?></textarea>
            <?php endif; ?>
        </section>
    </div>

    <section class="card" style="margin-top: 16px;">
        <h2>Your Message Index</h2>
        <?php if (!$messages): ?>
            <p>No encrypted messages found.</p>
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
</body>
</html>
