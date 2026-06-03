<?php
declare(strict_types=1);

session_start();
header('Content-Type: application/json; charset=utf-8');

require __DIR__ . '/config/db.php';

function respond(array $data, int $status = 200): void
{
    http_response_code($status);
    echo json_encode($data, JSON_UNESCAPED_UNICODE);
    exit;
}

function requestData(): array
{
    $raw = file_get_contents('php://input');
    if (!$raw) {
        return $_POST ?: [];
    }

    $decoded = json_decode($raw, true);
    return is_array($decoded) ? $decoded : [];
}

function requireAuth(): int
{
    if (empty($_SESSION['user_id'])) {
        respond([
            'success' => false,
            'message' => 'Please login first.'
        ], 401);
    }

    return (int) $_SESSION['user_id'];
}

function loadUser(PDO $pdo, int $userId): ?array
{
    $statement = $pdo->prepare('SELECT id, first_name, last_name, email, phone, company, website, bio, plan, created_at FROM users WHERE id = ?');
    $statement->execute([$userId]);
    $user = $statement->fetch();

    return $user ?: null;
}

function loadContacts(PDO $pdo, int $userId): array
{
    $statement = $pdo->prepare('
        SELECT id, email, company, fax, tags, status, created_at
        FROM contacts
        WHERE user_id = ?
        ORDER BY id DESC
    ');
    $statement->execute([$userId]);

    $contacts = [];
    foreach ($statement->fetchAll() as $row) {
        $row['tags'] = $row['tags'] ? json_decode($row['tags'], true) : [];
        $row['tags'] = is_array($row['tags']) ? $row['tags'] : [];
        $row['tags_text'] = implode(', ', $row['tags']);
        $row['name'] = strstr($row['email'], '@', true) ?: $row['email'];
        $contacts[] = $row;
    }

    return $contacts;
}

function loadCampaigns(PDO $pdo, int $userId): array
{
    $statement = $pdo->prepare('
        SELECT id, name, subject, sender_name, sender_email, content, recipients_raw, audience_tags, audience_notes,
               status, recipients_count, opens_count, clicks_count, schedule_at, sent_at, created_at, updated_at
        FROM campaigns
        WHERE user_id = ?
        ORDER BY id DESC
    ');
    $statement->execute([$userId]);
    return $statement->fetchAll();
}

function bootstrapPayload(PDO $pdo, int $userId, ?string $message = null): array
{
    $payload = [
        'success' => true,
        'authenticated' => true,
        'user' => loadUser($pdo, $userId),
        'contacts' => loadContacts($pdo, $userId),
        'campaigns' => loadCampaigns($pdo, $userId),
    ];

    if ($message !== null) {
        $payload['message'] = $message;
    }

    return $payload;
}

function validateEmailList(string $raw): array
{
    $emails = preg_split('/[\s,;]+/', trim($raw)) ?: [];
    $valid = [];

    foreach ($emails as $email) {
        $clean = strtolower(trim($email));
        if ($clean !== '' && filter_var($clean, FILTER_VALIDATE_EMAIL)) {
            $valid[$clean] = $clean;
        }
    }

    return array_values($valid);
}

function campaignSendResult(array $campaign): array
{
    $emails = validateEmailList((string) ($campaign['recipients_raw'] ?? ''));
    if (!$emails) {
        return [
            'attempted' => 0,
            'sent' => 0,
            'opens' => 0,
            'clicks' => 0,
            'message' => 'Campaign marked as sent, but no valid recipients were found.'
        ];
    }

    $senderName = trim((string) ($campaign['sender_name'] ?? 'MailFlow'));
    $senderEmail = trim((string) ($campaign['sender_email'] ?? 'no-reply@example.com'));
    $subject = (string) ($campaign['subject'] ?? '');
    $content = (string) ($campaign['content'] ?? '');

    $headers = [
        'MIME-Version: 1.0',
        'Content-type: text/html; charset=UTF-8',
        'From: ' . sprintf('%s <%s>', $senderName !== '' ? $senderName : 'MailFlow', $senderEmail),
    ];

    $sentCount = 0;
    foreach ($emails as $email) {
        if (@mail($email, $subject, $content, implode("\r\n", $headers))) {
            $sentCount++;
        }
    }

    return [
        'attempted' => count($emails),
        'sent' => $sentCount,
        'opens' => (int) floor(count($emails) * 0.42),
        'clicks' => (int) floor(count($emails) * 0.12),
        'message' => $sentCount > 0
            ? "Campaign sent to {$sentCount} recipient(s)."
            : 'Campaign saved with sent status, but PHP mail() did not report successful delivery.'
    ];
}

$action = $_GET['action'] ?? '';
$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
$data = requestData();

try {
    if ($action === 'session' && $method === 'GET') {
        if (empty($_SESSION['user_id'])) {
            respond([
                'success' => true,
                'authenticated' => false
            ]);
        }

        respond(bootstrapPayload($pdo, (int) $_SESSION['user_id']));
    }

    if ($action === 'register' && $method === 'POST') {
        $firstName = trim((string) ($data['first_name'] ?? ''));
        $lastName = trim((string) ($data['last_name'] ?? ''));
        $email = strtolower(trim((string) ($data['email'] ?? '')));
        $password = (string) ($data['password'] ?? '');

        if ($firstName === '' || $lastName === '') {
            respond(['success' => false, 'message' => 'First name and last name are required.'], 422);
        }

        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            respond(['success' => false, 'message' => 'Please enter a valid email address.'], 422);
        }

        if (strlen($password) < 6) {
            respond(['success' => false, 'message' => 'Password must be at least 6 characters.'], 422);
        }

        $check = $pdo->prepare('SELECT id FROM users WHERE email = ? LIMIT 1');
        $check->execute([$email]);
        if ($check->fetch()) {
            respond(['success' => false, 'message' => 'This email is already registered.'], 409);
        }

        $insert = $pdo->prepare('
            INSERT INTO users (first_name, last_name, email, password, plan)
            VALUES (?, ?, ?, ?, ?)
        ');
        $insert->execute([$firstName, $lastName, $email, password_hash($password, PASSWORD_DEFAULT), 'Free']);

        $_SESSION['user_id'] = (int) $pdo->lastInsertId();
        session_regenerate_id(true);
        respond(bootstrapPayload($pdo, (int) $_SESSION['user_id'], 'Account created successfully.'));
    }

    if ($action === 'login' && $method === 'POST') {
        $email = strtolower(trim((string) ($data['email'] ?? '')));
        $password = (string) ($data['password'] ?? '');

        if (!filter_var($email, FILTER_VALIDATE_EMAIL) || $password === '') {
            respond(['success' => false, 'message' => 'Email and password are required.'], 422);
        }

        $statement = $pdo->prepare('SELECT id, password FROM users WHERE email = ? LIMIT 1');
        $statement->execute([$email]);
        $user = $statement->fetch();

        if (!$user || !password_verify($password, $user['password'])) {
            respond(['success' => false, 'message' => 'Invalid email or password.'], 401);
        }

        $_SESSION['user_id'] = (int) $user['id'];
        session_regenerate_id(true);
        respond(bootstrapPayload($pdo, (int) $_SESSION['user_id'], 'Login successful.'));
    }

    if ($action === 'logout' && $method === 'POST') {
        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(session_name(), '', time() - 42000, $params['path'], $params['domain'], $params['secure'], $params['httponly']);
        }
        session_destroy();

        respond([
            'success' => true,
            'authenticated' => false,
            'message' => 'Logged out successfully.'
        ]);
    }

    if ($action === 'contacts' && $method === 'GET') {
        $userId = requireAuth();
        respond([
            'success' => true,
            'contacts' => loadContacts($pdo, $userId)
        ]);
    }

    if ($action === 'contacts' && $method === 'POST') {
        $userId = requireAuth();
        $contactId = isset($data['id']) && $data['id'] !== '' ? (int) $data['id'] : 0;
        $emails = $data['emails'] ?? [];
        $emails = is_array($emails) ? $emails : [];
        $emails = array_values(array_unique(array_filter(array_map(static function ($email) {
            $clean = strtolower(trim((string) $email));
            return filter_var($clean, FILTER_VALIDATE_EMAIL) ? $clean : null;
        }, $emails))));

        if (!$emails) {
            respond(['success' => false, 'message' => 'Please provide at least one valid email address.'], 422);
        }

        $company = trim((string) ($data['company'] ?? ''));
        $fax = trim((string) ($data['fax'] ?? ''));
        $status = trim((string) ($data['status'] ?? 'active'));
        $tagsText = trim((string) ($data['tags'] ?? ''));
        $tags = array_values(array_filter(array_map('trim', explode(',', $tagsText))));
        $tagsJson = json_encode($tags, JSON_UNESCAPED_UNICODE);

        if ($contactId > 0) {
            $check = $pdo->prepare('SELECT id FROM contacts WHERE id = ? AND user_id = ? LIMIT 1');
            $check->execute([$contactId, $userId]);
            if (!$check->fetch()) {
                respond(['success' => false, 'message' => 'Contact not found.'], 404);
            }

            $duplicate = $pdo->prepare('SELECT id FROM contacts WHERE user_id = ? AND email = ? AND id <> ? LIMIT 1');
            $duplicate->execute([$userId, $emails[0], $contactId]);
            if ($duplicate->fetch()) {
                respond(['success' => false, 'message' => 'You already have a contact with this email.'], 409);
            }

            $update = $pdo->prepare('
                UPDATE contacts
                SET email = ?, company = ?, fax = ?, tags = ?, status = ?, updated_at = NOW()
                WHERE id = ? AND user_id = ?
            ');
            $update->execute([$emails[0], $company, $fax, $tagsJson, $status, $contactId, $userId]);

            respond([
                'success' => true,
                'message' => 'Contact updated successfully.',
                'contacts' => loadContacts($pdo, $userId)
            ]);
        }

        $insert = $pdo->prepare('
            INSERT INTO contacts (user_id, email, company, fax, tags, status)
            VALUES (?, ?, ?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE
                company = VALUES(company),
                fax = VALUES(fax),
                tags = VALUES(tags),
                status = VALUES(status),
                updated_at = NOW()
        ');

        foreach ($emails as $email) {
            $insert->execute([$userId, $email, $company, $fax, $tagsJson, $status]);
        }

        respond([
            'success' => true,
            'message' => 'Contact(s) saved successfully.',
            'contacts' => loadContacts($pdo, $userId)
        ]);
    }

    if ($action === 'contact_delete' && $method === 'POST') {
        $userId = requireAuth();
        $ids = $data['ids'] ?? [];
        $ids = is_array($ids) ? array_values(array_filter(array_map('intval', $ids))) : [];

        if (!$ids) {
            respond(['success' => false, 'message' => 'No contacts selected.'], 422);
        }

        $placeholders = implode(',', array_fill(0, count($ids), '?'));
        $statement = $pdo->prepare("DELETE FROM contacts WHERE user_id = ? AND id IN ({$placeholders})");
        $statement->execute(array_merge([$userId], $ids));

        respond([
            'success' => true,
            'message' => 'Contact(s) deleted successfully.',
            'contacts' => loadContacts($pdo, $userId)
        ]);
    }

    if ($action === 'campaigns' && $method === 'GET') {
        $userId = requireAuth();
        respond([
            'success' => true,
            'campaigns' => loadCampaigns($pdo, $userId)
        ]);
    }

    if ($action === 'campaigns' && $method === 'POST') {
        $userId = requireAuth();
        $campaignId = isset($data['id']) && $data['id'] !== '' ? (int) $data['id'] : 0;

        $name = trim((string) ($data['name'] ?? ''));
        $subject = trim((string) ($data['subject'] ?? ''));
        $senderName = trim((string) ($data['sender_name'] ?? ''));
        $senderEmail = trim((string) ($data['sender_email'] ?? ''));
        $content = trim((string) ($data['content'] ?? ''));
        $recipientsRaw = trim((string) ($data['recipients_raw'] ?? ''));
        $audienceTags = trim((string) ($data['audience_tags'] ?? ''));
        $audienceNotes = trim((string) ($data['audience_notes'] ?? ''));
        $status = trim((string) ($data['status'] ?? 'draft'));
        $scheduleAt = trim((string) ($data['schedule_at'] ?? ''));
        $scheduleAt = $scheduleAt !== '' ? str_replace('T', ' ', $scheduleAt) . ':00' : null;

        if ($name === '' || $subject === '') {
            respond(['success' => false, 'message' => 'Campaign name and subject are required.'], 422);
        }

        if ($senderEmail !== '' && !filter_var($senderEmail, FILTER_VALIDATE_EMAIL)) {
            respond(['success' => false, 'message' => 'Please enter a valid sender email.'], 422);
        }

        $payload = [
            'name' => $name,
            'subject' => $subject,
            'sender_name' => $senderName,
            'sender_email' => $senderEmail,
            'content' => $content,
            'recipients_raw' => $recipientsRaw,
            'audience_tags' => $audienceTags,
            'audience_notes' => $audienceNotes,
            'status' => $status,
            'schedule_at' => $scheduleAt,
            'recipients_count' => 0,
            'opens_count' => 0,
            'clicks_count' => 0,
            'sent_at' => null,
        ];

        if ($status === 'sent') {
            $send = campaignSendResult($payload);
            $payload['recipients_count'] = $send['attempted'];
            $payload['opens_count'] = $send['opens'];
            $payload['clicks_count'] = $send['clicks'];
            $payload['sent_at'] = date('Y-m-d H:i:s');
            $message = $send['message'];
        } else {
            $message = $campaignId > 0 ? 'Campaign updated successfully.' : 'Campaign created successfully.';
        }

        if ($campaignId > 0) {
            $check = $pdo->prepare('SELECT id FROM campaigns WHERE id = ? AND user_id = ? LIMIT 1');
            $check->execute([$campaignId, $userId]);
            if (!$check->fetch()) {
                respond(['success' => false, 'message' => 'Campaign not found.'], 404);
            }

            $update = $pdo->prepare('
                UPDATE campaigns
                SET name = ?, subject = ?, sender_name = ?, sender_email = ?, content = ?, recipients_raw = ?,
                    audience_tags = ?, audience_notes = ?, status = ?, recipients_count = ?, opens_count = ?, clicks_count = ?,
                    schedule_at = ?, sent_at = ?, updated_at = NOW()
                WHERE id = ? AND user_id = ?
            ');
            $update->execute([
                $payload['name'],
                $payload['subject'],
                $payload['sender_name'],
                $payload['sender_email'],
                $payload['content'],
                $payload['recipients_raw'],
                $payload['audience_tags'],
                $payload['audience_notes'],
                $payload['status'],
                $payload['recipients_count'],
                $payload['opens_count'],
                $payload['clicks_count'],
                $payload['schedule_at'],
                $payload['sent_at'],
                $campaignId,
                $userId
            ]);
        } else {
            $insert = $pdo->prepare('
                INSERT INTO campaigns (
                    user_id, name, subject, sender_name, sender_email, content, recipients_raw,
                    audience_tags, audience_notes, status, recipients_count, opens_count, clicks_count, schedule_at, sent_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ');
            $insert->execute([
                $userId,
                $payload['name'],
                $payload['subject'],
                $payload['sender_name'],
                $payload['sender_email'],
                $payload['content'],
                $payload['recipients_raw'],
                $payload['audience_tags'],
                $payload['audience_notes'],
                $payload['status'],
                $payload['recipients_count'],
                $payload['opens_count'],
                $payload['clicks_count'],
                $payload['schedule_at'],
                $payload['sent_at']
            ]);
        }

        respond([
            'success' => true,
            'message' => $message,
            'campaigns' => loadCampaigns($pdo, $userId)
        ]);
    }

    if ($action === 'campaign_view' && $method === 'GET') {
        $userId = requireAuth();
        $campaignId = (int) ($_GET['id'] ?? 0);
        if ($campaignId <= 0) {
            respond(['success' => false, 'message' => 'Campaign id is required.'], 422);
        }

        $statement = $pdo->prepare('
            SELECT id, name, subject, sender_name, sender_email, content, recipients_raw, audience_tags, audience_notes,
                   status, recipients_count, opens_count, clicks_count, schedule_at, sent_at, created_at, updated_at
            FROM campaigns
            WHERE id = ? AND user_id = ?
            LIMIT 1
        ');
        $statement->execute([$campaignId, $userId]);
        $campaign = $statement->fetch();

        if (!$campaign) {
            respond(['success' => false, 'message' => 'Campaign not found.'], 404);
        }

        respond([
            'success' => true,
            'campaign' => $campaign
        ]);
    }

    if ($action === 'campaign_delete' && $method === 'POST') {
        $userId = requireAuth();
        $campaignId = (int) ($data['id'] ?? 0);
        if ($campaignId <= 0) {
            respond(['success' => false, 'message' => 'Campaign id is required.'], 422);
        }

        $delete = $pdo->prepare('DELETE FROM campaigns WHERE id = ? AND user_id = ?');
        $delete->execute([$campaignId, $userId]);

        respond([
            'success' => true,
            'message' => 'Campaign deleted successfully.',
            'campaigns' => loadCampaigns($pdo, $userId)
        ]);
    }

    if ($action === 'profile_update' && $method === 'POST') {
        $userId = requireAuth();
        $firstName = trim((string) ($data['first_name'] ?? ''));
        $lastName = trim((string) ($data['last_name'] ?? ''));
        $email = strtolower(trim((string) ($data['email'] ?? '')));
        $phone = trim((string) ($data['phone'] ?? ''));
        $company = trim((string) ($data['company'] ?? ''));
        $website = trim((string) ($data['website'] ?? ''));
        $bio = trim((string) ($data['bio'] ?? ''));

        if ($firstName === '' || $lastName === '') {
            respond(['success' => false, 'message' => 'First name and last name are required.'], 422);
        }

        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            respond(['success' => false, 'message' => 'Please enter a valid email address.'], 422);
        }

        $check = $pdo->prepare('SELECT id FROM users WHERE email = ? AND id <> ? LIMIT 1');
        $check->execute([$email, $userId]);
        if ($check->fetch()) {
            respond(['success' => false, 'message' => 'That email is already used by another account.'], 409);
        }

        $update = $pdo->prepare('
            UPDATE users
            SET first_name = ?, last_name = ?, email = ?, phone = ?, company = ?, website = ?, bio = ?, updated_at = NOW()
            WHERE id = ?
        ');
        $update->execute([$firstName, $lastName, $email, $phone, $company, $website, $bio, $userId]);

        respond([
            'success' => true,
            'message' => 'Profile updated successfully.',
            'user' => loadUser($pdo, $userId)
        ]);
    }

    if ($action === 'password_change' && $method === 'POST') {
        $userId = requireAuth();
        $currentPassword = (string) ($data['current_password'] ?? '');
        $newPassword = (string) ($data['new_password'] ?? '');

        if (strlen($newPassword) < 6) {
            respond(['success' => false, 'message' => 'New password must be at least 6 characters.'], 422);
        }

        $statement = $pdo->prepare('SELECT password FROM users WHERE id = ? LIMIT 1');
        $statement->execute([$userId]);
        $user = $statement->fetch();

        if (!$user || !password_verify($currentPassword, $user['password'])) {
            respond(['success' => false, 'message' => 'Current password is incorrect.'], 401);
        }

        $update = $pdo->prepare('UPDATE users SET password = ?, updated_at = NOW() WHERE id = ?');
        $update->execute([password_hash($newPassword, PASSWORD_DEFAULT), $userId]);

        respond([
            'success' => true,
            'message' => 'Password updated successfully.'
        ]);
    }

    if ($action === 'delete_account' && $method === 'POST') {
        $userId = requireAuth();
        $delete = $pdo->prepare('DELETE FROM users WHERE id = ?');
        $delete->execute([$userId]);

        $_SESSION = [];
        session_destroy();

        respond([
            'success' => true,
            'message' => 'Account deleted successfully.'
        ]);
    }

    respond([
        'success' => false,
        'message' => 'Invalid API route.'
    ], 404);
} catch (Throwable $exception) {
    respond([
        'success' => false,
        'message' => 'Server error: ' . $exception->getMessage()
    ], 500);
}
