<?php
declare(strict_types=1);

const STORAGE_DIR = __DIR__ . DIRECTORY_SEPARATOR . 'storage';
const ADMIN_FILE = STORAGE_DIR . DIRECTORY_SEPARATOR . 'admin.json';
const BORROWERS_FILE = STORAGE_DIR . DIRECTORY_SEPARATOR . 'borrowers.json';
const DEBTS_FILE = STORAGE_DIR . DIRECTORY_SEPARATOR . 'debts.json';
const LOCK_FILE = STORAGE_DIR . DIRECTORY_SEPARATOR . 'app.lock';

$isHttps = isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
session_set_cookie_params([
    'httponly' => true,
    'secure' => $isHttps,
    'samesite' => 'Strict',
]);
session_start();

header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: same-origin');
header("Content-Security-Policy: default-src 'self'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");

if (!is_dir(STORAGE_DIR) && !mkdir(STORAGE_DIR, 0700, true) && !is_dir(STORAGE_DIR)) {
    http_response_code(500);
    exit('The storage directory could not be created.');
}

if (!isset($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

function h($value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function loadJson(string $path, array $default = []): array
{
    if (!is_file($path)) {
        return $default;
    }

    $contents = file_get_contents($path);
    if ($contents === false) {
        throw new RuntimeException('Could not read a data file. Check storage folder permissions.');
    }

    try {
        $data = json_decode($contents, true, 512, JSON_THROW_ON_ERROR);
    } catch (JsonException $exception) {
        throw new RuntimeException('A JSON data file is invalid. Restore a valid backup before continuing.');
    }

    if (!is_array($data)) {
        throw new RuntimeException('A JSON data file has an invalid format.');
    }

    return $data;
}

function saveJson(string $path, array $data): void
{
    try {
        $json = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR) . PHP_EOL;
    } catch (JsonException $exception) {
        throw new RuntimeException('The data could not be encoded as JSON.');
    }

    if (file_put_contents($path, $json, LOCK_EX) === false) {
        throw new RuntimeException('Could not save data. Check storage folder permissions.');
    }
}

function lockData()
{
    $handle = fopen(LOCK_FILE, 'c');
    if ($handle === false || !flock($handle, LOCK_EX)) {
        if (is_resource($handle)) {
            fclose($handle);
        }
        throw new RuntimeException('Could not lock the data files. Please try again.');
    }

    return $handle;
}

function unlockData($handle): void
{
    flock($handle, LOCK_UN);
    fclose($handle);
}

function csrfField(): string
{
    return '<input type="hidden" name="csrf_token" value="' . h($_SESSION['csrf_token']) . '">';
}

function verifyCsrf(): void
{
    $token = isset($_POST['csrf_token']) ? (string)$_POST['csrf_token'] : '';
    if (!hash_equals((string)$_SESSION['csrf_token'], $token)) {
        throw new RuntimeException('Your session expired. Refresh the page and try again.');
    }
}

function requireAdmin(): void
{
    if (empty($_SESSION['admin'])) {
        throw new RuntimeException('Please log in to continue.');
    }
}

function redirect(string $url = 'index.php'): void
{
    header('Location: ' . $url);
    exit;
}

function setFlash(string $type, string $message): void
{
    $_SESSION['flash'] = ['type' => $type, 'message' => $message];
}

function finishAction(string $message, string $view): void
{
    setFlash('success', $message);
    redirect('index.php?view=' . rawurlencode($view));
}

function textInput(string $key, string $label, int $maxLength, bool $required = false): string
{
    $value = trim((string)($_POST[$key] ?? ''));
    if ($required && $value === '') {
        throw new InvalidArgumentException($label . ' is required.');
    }
    if (strlen($value) > $maxLength) {
        throw new InvalidArgumentException($label . ' must be ' . $maxLength . ' characters or fewer.');
    }
    return $value;
}

function validDate(string $value, string $label = 'Date'): string
{
    $date = DateTime::createFromFormat('!Y-m-d', $value);
    $errors = DateTime::getLastErrors();
    if ($date === false || ($errors !== false && ($errors['warning_count'] > 0 || $errors['error_count'] > 0)) || $date->format('Y-m-d') !== $value) {
        throw new InvalidArgumentException($label . ' must be a valid date.');
    }
    return $value;
}

function amountToCents(string $value, string $label = 'Amount'): int
{
    $value = trim($value);
    if (!preg_match('/^\d{1,9}(?:\.\d{1,2})?$/', $value)) {
        throw new InvalidArgumentException($label . ' must be a positive number with up to two decimal places.');
    }

    $parts = explode('.', $value, 2);
    $whole = (int)$parts[0];
    $fraction = isset($parts[1]) ? (int)str_pad($parts[1], 2, '0') : 0;
    $cents = $whole * 100 + $fraction;
    if ($cents <= 0) {
        throw new InvalidArgumentException($label . ' must be greater than zero.');
    }
    return $cents;
}

function money(int $cents): string
{
    return number_format($cents / 100, 2, '.', ',');
}

function borrowerName(array $borrowers, string $id): string
{
    foreach ($borrowers as $borrower) {
        if (($borrower['id'] ?? '') === $id) {
            return (string)$borrower['name'];
        }
    }
    return 'Unknown borrower';
}

function debtPaid(array $debt): int
{
    $total = 0;
    foreach (($debt['payments'] ?? []) as $payment) {
        $total += (int)($payment['amount_cents'] ?? 0);
    }
    return $total;
}

function debtBalance(array $debt): int
{
    return max(0, (int)($debt['amount_cents'] ?? 0) - debtPaid($debt));
}

function debtStatus(array $debt): string
{
    $paid = debtPaid($debt);
    if ($paid <= 0) {
        return 'Unpaid';
    }
    return debtBalance($debt) === 0 ? 'Paid' : 'Partially paid';
}

function findById(array $rows, string $id): ?array
{
    foreach ($rows as $row) {
        if (($row['id'] ?? '') === $id) {
            return $row;
        }
    }
    return null;
}

function validEmail(string $email): string
{
    if ($email !== '' && filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
        throw new InvalidArgumentException('Enter a valid email address.');
    }
    return $email;
}

function borrowerFields(): array
{
    $name = textInput('name', 'Borrower name', 120, true);
    $phone = textInput('phone', 'Phone', 40);
    $email = validEmail(textInput('email', 'Email', 190));
    $address = textInput('address', 'Address', 500);
    return compact('name', 'phone', 'email', 'address');
}

function newId(): string
{
    return bin2hex(random_bytes(16));
}

function csvSafeCell(string $value): string
{
    if (preg_match('/^[\s]*[=+\-@]/', $value)) {
        return "'" . $value;
    }
    return $value;
}

function exportDebts(array $borrowers, array $debts): void
{
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="debt-records-' . date('Y-m-d') . '.csv"');
    header('Cache-Control: no-store, no-cache, must-revalidate');
    $output = fopen('php://output', 'w');
    if ($output === false) {
        throw new RuntimeException('Could not create the CSV export.');
    }
    fwrite($output, "\xEF\xBB\xBF");
    fputcsv($output, ['borrower_name', 'amount', 'date', 'description', 'total_paid', 'balance', 'status']);
    foreach ($debts as $debt) {
        fputcsv($output, [
            csvSafeCell(borrowerName($borrowers, (string)$debt['borrower_id'])),
            number_format(((int)$debt['amount_cents']) / 100, 2, '.', ''),
            (string)$debt['date'],
            csvSafeCell((string)$debt['description']),
            number_format(debtPaid($debt) / 100, 2, '.', ''),
            number_format(debtBalance($debt) / 100, 2, '.', ''),
            debtStatus($debt),
        ]);
    }
    fclose($output);
    exit;
}

function importDebts(array $borrowers, array &$debts): int
{
    if (!isset($_FILES['csv_file']) || !is_array($_FILES['csv_file'])) {
        throw new InvalidArgumentException('Choose a CSV file to import.');
    }
    $file = $_FILES['csv_file'];
    if (($file['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK || !is_uploaded_file((string)$file['tmp_name'])) {
        throw new InvalidArgumentException('The CSV upload failed. Choose a valid file and try again.');
    }
    if ((int)$file['size'] > 2 * 1024 * 1024) {
        throw new InvalidArgumentException('CSV files must be 2 MB or smaller.');
    }

    $handle = fopen((string)$file['tmp_name'], 'rb');
    if ($handle === false) {
        throw new RuntimeException('The uploaded CSV file could not be read.');
    }
    $header = fgetcsv($handle, 0, ',', '"', '\\');
    if (!is_array($header)) {
        fclose($handle);
        throw new InvalidArgumentException('The CSV file is empty.');
    }
    $header[0] = preg_replace('/^\xEF\xBB\xBF/', '', (string)$header[0]);
    $header = array_map(static function ($value): string {
        return strtolower(trim((string)$value));
    }, $header);
    $required = ['borrower_name', 'amount', 'date', 'description'];
    if (array_slice($header, 0, 4) !== $required) {
        fclose($handle);
        throw new InvalidArgumentException('CSV columns must start with: borrower_name, amount, date, description.');
    }

    $borrowersByName = [];
    foreach ($borrowers as $borrower) {
        $key = strtolower(trim((string)$borrower['name']));
        if (isset($borrowersByName[$key])) {
            $borrowersByName[$key] = null;
        } else {
            $borrowersByName[$key] = $borrower;
        }
    }

    $newDebts = [];
    $line = 1;
    while (($row = fgetcsv($handle, 0, ',', '"', '\\')) !== false) {
        $line++;
        if ($row === [null] || (count($row) === 1 && trim((string)$row[0]) === '')) {
            continue;
        }
        if ($line > 1001) {
            fclose($handle);
            throw new InvalidArgumentException('CSV imports are limited to 1,000 records.');
        }
        $row = array_pad($row, 4, '');
        $name = trim((string)$row[0]);
        $key = strtolower($name);
        if ($name === '' || !isset($borrowersByName[$key]) || $borrowersByName[$key] === null) {
            fclose($handle);
            throw new InvalidArgumentException('CSV row ' . $line . ' must match exactly one existing borrower by name.');
        }
        $description = trim((string)$row[3]);
        if (strlen($description) > 1000) {
            fclose($handle);
            throw new InvalidArgumentException('Description on CSV row ' . $line . ' is too long.');
        }
        try {
            $amount = amountToCents((string)$row[1], 'Amount on CSV row ' . $line);
            $date = validDate(trim((string)$row[2]), 'Date on CSV row ' . $line);
        } catch (InvalidArgumentException $exception) {
            fclose($handle);
            throw $exception;
        }
        $newDebts[] = [
            'id' => newId(),
            'borrower_id' => (string)$borrowersByName[$key]['id'],
            'amount_cents' => $amount,
            'date' => $date,
            'description' => $description,
            'created_at' => date(DATE_ATOM),
            'payments' => [],
        ];
    }
    fclose($handle);

    if (count($newDebts) === 0) {
        throw new InvalidArgumentException('The CSV file contains no debt records to import.');
    }
    $debts = array_merge($debts, $newDebts);
    return count($newDebts);
}

$postError = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        verifyCsrf();
        $action = (string)($_POST['action'] ?? '');

        if ($action === 'setup_admin') {
            if (is_file(ADMIN_FILE)) {
                throw new RuntimeException('Admin setup is already complete. Please log in.');
            }
            $username = trim((string)($_POST['username'] ?? ''));
            $password = (string)($_POST['password'] ?? '');
            $confirmation = (string)($_POST['password_confirmation'] ?? '');
            if (!preg_match('/^[A-Za-z0-9._-]{3,32}$/', $username)) {
                throw new InvalidArgumentException('Username must be 3–32 characters and use letters, numbers, dots, underscores, or hyphens.');
            }
            if (strlen($password) < 12) {
                throw new InvalidArgumentException('Password must be at least 12 characters.');
            }
            if ($password !== $confirmation) {
                throw new InvalidArgumentException('The passwords do not match.');
            }
            $lock = lockData();
            try {
                if (is_file(ADMIN_FILE)) {
                    throw new RuntimeException('Admin setup is already complete. Please log in.');
                }
                saveJson(ADMIN_FILE, [
                    'username' => $username,
                    'password_hash' => password_hash($password, PASSWORD_DEFAULT),
                ]);
                saveJson(BORROWERS_FILE, []);
                saveJson(DEBTS_FILE, []);
            } finally {
                unlockData($lock);
            }
            session_regenerate_id(true);
            $_SESSION['admin'] = $username;
            finishAction('Admin account created. Welcome to the dashboard.', 'dashboard');
        }

        if ($action === 'login') {
            $admin = loadJson(ADMIN_FILE);
            $username = trim((string)($_POST['username'] ?? ''));
            $password = (string)($_POST['password'] ?? '');
            if (($admin['username'] ?? null) !== $username || !password_verify($password, (string)($admin['password_hash'] ?? ''))) {
                throw new InvalidArgumentException('Incorrect username or password.');
            }
            session_regenerate_id(true);
            $_SESSION['admin'] = $username;
            redirect('index.php?view=dashboard');
        }

        requireAdmin();
        if ($action === 'logout') {
            $_SESSION = [];
            session_regenerate_id(true);
            $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
            setFlash('success', 'You have been logged out.');
            redirect('index.php');
        }

        $lock = lockData();
        try {
            $borrowers = loadJson(BORROWERS_FILE);
            $debts = loadJson(DEBTS_FILE);

            if ($action === 'borrower_add') {
                $fields = borrowerFields();
                $borrowers[] = ['id' => newId(), 'created_at' => date(DATE_ATOM)] + $fields;
                saveJson(BORROWERS_FILE, $borrowers);
                finishAction('Borrower added.', 'borrowers');
            }

            if ($action === 'borrower_update') {
                $id = (string)($_POST['id'] ?? '');
                $index = null;
                foreach ($borrowers as $key => $borrower) {
                    if (($borrower['id'] ?? '') === $id) {
                        $index = $key;
                        break;
                    }
                }
                if ($index === null) {
                    throw new InvalidArgumentException('Borrower not found.');
                }
                $borrowers[$index] = array_merge($borrowers[$index], borrowerFields(), ['updated_at' => date(DATE_ATOM)]);
                saveJson(BORROWERS_FILE, $borrowers);
                finishAction('Borrower details updated.', 'borrowers');
            }

            if ($action === 'borrower_delete') {
                $id = (string)($_POST['id'] ?? '');
                if (findById($borrowers, $id) === null) {
                    throw new InvalidArgumentException('Borrower not found.');
                }
                foreach ($debts as $debt) {
                    if (($debt['borrower_id'] ?? '') === $id) {
                        throw new InvalidArgumentException('This borrower has debt history and cannot be deleted.');
                    }
                }
                $borrowers = array_values(array_filter($borrowers, static function ($borrower) use ($id): bool {
                    return ($borrower['id'] ?? '') !== $id;
                }));
                saveJson(BORROWERS_FILE, $borrowers);
                finishAction('Borrower deleted.', 'borrowers');
            }

            if ($action === 'debt_add') {
                $borrowerId = (string)($_POST['borrower_id'] ?? '');
                if (findById($borrowers, $borrowerId) === null) {
                    throw new InvalidArgumentException('Choose an existing borrower.');
                }
                $amount = amountToCents((string)($_POST['amount'] ?? ''));
                $date = validDate(trim((string)($_POST['date'] ?? '')), 'Borrowing date');
                $description = textInput('description', 'Description', 1000);
                $debts[] = [
                    'id' => newId(),
                    'borrower_id' => $borrowerId,
                    'amount_cents' => $amount,
                    'date' => $date,
                    'description' => $description,
                    'created_at' => date(DATE_ATOM),
                    'payments' => [],
                ];
                saveJson(DEBTS_FILE, $debts);
                finishAction('Debt recorded.', 'debts');
            }

            if ($action === 'payment_add') {
                $debtId = (string)($_POST['debt_id'] ?? '');
                $index = null;
                foreach ($debts as $key => $debt) {
                    if (($debt['id'] ?? '') === $debtId) {
                        $index = $key;
                        break;
                    }
                }
                if ($index === null) {
                    throw new InvalidArgumentException('Debt record not found.');
                }
                $amount = amountToCents((string)($_POST['amount'] ?? ''), 'Payment');
                if ($amount > debtBalance($debts[$index])) {
                    throw new InvalidArgumentException('Payment cannot be greater than the remaining balance.');
                }
                $date = validDate(trim((string)($_POST['date'] ?? '')), 'Payment date');
                $note = textInput('note', 'Note', 500);
                $debts[$index]['payments'][] = [
                    'id' => newId(),
                    'amount_cents' => $amount,
                    'date' => $date,
                    'note' => $note,
                    'created_at' => date(DATE_ATOM),
                ];
                saveJson(DEBTS_FILE, $debts);
                finishAction('Payment recorded.', 'debts');
            }

            if ($action === 'csv_import') {
                $count = importDebts($borrowers, $debts);
                saveJson(DEBTS_FILE, $debts);
                finishAction($count . ' debt record(s) imported.', 'debts');
            }

            throw new InvalidArgumentException('Unknown action.');
        } finally {
            unlockData($lock);
        }
    } catch (InvalidArgumentException $exception) {
        $postError = $exception->getMessage();
    } catch (RuntimeException $exception) {
        $postError = $exception->getMessage();
    }
}

$flash = $_SESSION['flash'] ?? null;
unset($_SESSION['flash']);
$isSetup = !is_file(ADMIN_FILE);
$isLoggedIn = !$isSetup && !empty($_SESSION['admin']);
$view = isset($_GET['view']) ? (string)$_GET['view'] : 'dashboard';
$validViews = ['dashboard', 'borrowers', 'debts', 'history'];
if (!in_array($view, $validViews, true)) {
    $view = 'dashboard';
}

if (isset($_GET['export']) && $_GET['export'] === 'debts' && $isLoggedIn) {
    try {
        $lock = lockData();
        try {
            exportDebts(loadJson(BORROWERS_FILE), loadJson(DEBTS_FILE));
        } finally {
            unlockData($lock);
        }
    } catch (RuntimeException $exception) {
        $postError = $exception->getMessage();
    }
}

$borrowers = [];
$debts = [];
$dataError = '';
if ($isLoggedIn) {
    try {
        $borrowers = loadJson(BORROWERS_FILE);
        $debts = loadJson(DEBTS_FILE);
    } catch (RuntimeException $exception) {
        $dataError = $exception->getMessage();
    }
}

$totalDebt = 0;
$totalPaid = 0;
$totalBalance = 0;
foreach ($debts as $debt) {
    $totalDebt += (int)($debt['amount_cents'] ?? 0);
    $totalPaid += debtPaid($debt);
    $totalBalance += debtBalance($debt);
}

$search = trim((string)($_GET['q'] ?? ''));
$statusFilter = (string)($_GET['status'] ?? '');
$editingBorrower = null;
if ($view === 'borrowers' && isset($_GET['edit'])) {
    $editingBorrower = findById($borrowers, (string)$_GET['edit']);
}

$transactions = [];
foreach ($debts as $debt) {
    $transactions[] = [
        'date' => (string)($debt['date'] ?? ''),
        'created_at' => (string)($debt['created_at'] ?? ''),
        'type' => 'Borrowed',
        'name' => borrowerName($borrowers, (string)($debt['borrower_id'] ?? '')),
        'amount_cents' => (int)($debt['amount_cents'] ?? 0),
        'description' => (string)($debt['description'] ?? ''),
    ];
    foreach (($debt['payments'] ?? []) as $payment) {
        $transactions[] = [
            'date' => (string)($payment['date'] ?? ''),
            'created_at' => (string)($payment['created_at'] ?? ''),
            'type' => 'Payment',
            'name' => borrowerName($borrowers, (string)($debt['borrower_id'] ?? '')),
            'amount_cents' => (int)($payment['amount_cents'] ?? 0),
            'description' => (string)($payment['note'] ?? ''),
        ];
    }
}
usort($transactions, static function ($a, $b): int {
    return strcmp($b['date'] . $b['created_at'], $a['date'] . $a['created_at']);
});

function navLink(string $target, string $label, string $view): string
{
    $active = $view === $target ? ' class="active"' : '';
    return '<a' . $active . ' href="index.php?view=' . h($target) . '">' . h($label) . '</a>';
}
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= $isLoggedIn ? h(ucfirst($view)) . ' · ' : '' ?>Listang Ledger</title>
    <link rel="stylesheet" href="assets/style.css">
</head>
<body>
<?php if (!$isLoggedIn): ?>
    <main class="auth-shell">
        <section class="auth-card">
            <a class="brand brand-auth" href="index.php"><span class="brand-mark">L</span><span>Listang<span class="brand-sub">DEBT LEDGER</span></span></a>
            <p class="eyebrow"><?= $isSetup ? 'FIRST-TIME SETUP' : 'ADMIN ACCESS' ?></p>
            <h1><?= $isSetup ? 'Create your admin account' : 'Welcome back' ?></h1>
            <p class="muted"><?= $isSetup ? 'Set up the one account that can access this local ledger.' : 'Sign in to manage borrowers, debts, and payments.' ?></p>
            <?php if ($postError !== ''): ?><div class="notice notice-error"><?= h($postError) ?></div><?php endif; ?>
            <?php if ($flash): ?><div class="notice notice-<?= h($flash['type']) ?>"><?= h($flash['message']) ?></div><?php endif; ?>
            <form method="post" class="stack-form">
                <?= csrfField() ?>
                <input type="hidden" name="action" value="<?= $isSetup ? 'setup_admin' : 'login' ?>">
                <label>Username<input name="username" autocomplete="username" required maxlength="32" value="<?= h($_POST['username'] ?? '') ?>"></label>
                <label>Password<input type="password" name="password" autocomplete="<?= $isSetup ? 'new-password' : 'current-password' ?>" required <?= $isSetup ? 'minlength="12"' : '' ?>></label>
                <?php if ($isSetup): ?>
                    <label>Confirm password<input type="password" name="password_confirmation" autocomplete="new-password" required minlength="12"></label>
                    <p class="field-hint">Use at least 12 characters. Your password is stored as a secure hash.</p>
                <?php endif; ?>
                <button class="button button-primary button-full" type="submit"><?= $isSetup ? 'Create admin account' : 'Sign in' ?></button>
            </form>
            <p class="auth-foot">Local access only · Borrowers do not have accounts</p>
        </section>
    </main>
<?php else: ?>
    <div class="app-shell">
        <aside class="sidebar">
            <a class="brand" href="index.php?view=dashboard"><span class="brand-mark">L</span><span>Listang<span class="brand-sub">DEBT LEDGER</span></span></a>
            <p class="nav-caption">WORKSPACE</p>
            <nav class="main-nav">
                <?= navLink('dashboard', 'Overview', $view) ?>
                <?= navLink('borrowers', 'Borrowers', $view) ?>
                <?= navLink('debts', 'Debts & payments', $view) ?>
                <?= navLink('history', 'Transaction history', $view) ?>
            </nav>
            <div class="sidebar-bottom">
                <div class="admin-chip"><span class="admin-avatar"><?= h(strtoupper(substr((string)$_SESSION['admin'], 0, 1))) ?></span><span><strong><?= h($_SESSION['admin']) ?></strong><small>Administrator</small></span></div>
                <form method="post">
                    <?= csrfField() ?>
                    <input type="hidden" name="action" value="logout">
                    <button class="logout-button" type="submit">Sign out <span aria-hidden="true">↗</span></button>
                </form>
                <p class="local-note"><span class="status-dot"></span> Local file storage</p>
            </div>
        </aside>

        <main class="main-content">
            <header class="topbar">
                <div><p class="eyebrow">YOUR PRIVATE LEDGER</p><h1><?= $view === 'dashboard' ? 'Overview' : ($view === 'borrowers' ? 'Borrowers' : ($view === 'debts' ? 'Debts & payments' : 'Transaction history')) ?></h1></div>
                <div class="today"><?= h(date('l, F j, Y')) ?></div>
            </header>
            <?php if ($postError !== ''): ?><div class="notice notice-error"><?= h($postError) ?></div><?php endif; ?>
            <?php if ($flash): ?><div class="notice notice-<?= h($flash['type']) ?>"><?= h($flash['message']) ?></div><?php endif; ?>
            <?php if ($dataError !== ''): ?><div class="notice notice-error"><?= h($dataError) ?></div><?php endif; ?>

            <?php if ($view === 'dashboard'): ?>
                <section class="welcome-row">
                    <div><h2>Good day, <?= h($_SESSION['admin']) ?>.</h2><p class="muted">Here’s the current picture of your lending activity.</p></div>
                    <a class="button button-primary" href="index.php?view=debts#record-debt">＋ Record a debt</a>
                </section>
                <section class="stat-grid">
                    <article class="stat-card"><span class="stat-icon icon-violet">♙</span><span class="stat-label">Total borrowers</span><strong><?= count($borrowers) ?></strong><span class="stat-foot">Registered in your ledger</span></article>
                    <article class="stat-card"><span class="stat-icon icon-blue">↗</span><span class="stat-label">Total debts</span><strong><?= h(money($totalDebt)) ?></strong><span class="stat-foot"><?= count($debts) ?> borrowing records</span></article>
                    <article class="stat-card"><span class="stat-icon icon-green">✓</span><span class="stat-label">Total payments</span><strong><?= h(money($totalPaid)) ?></strong><span class="stat-foot">Payments recorded</span></article>
                    <article class="stat-card stat-card-balance"><span class="stat-icon icon-amber">◷</span><span class="stat-label">Remaining balance</span><strong><?= h(money($totalBalance)) ?></strong><span class="stat-foot">Across all active debts</span></article>
                </section>
                <section class="panel">
                    <div class="panel-heading"><div><h2>Recent activity</h2><p class="muted">The latest borrowing and payment records</p></div><a class="text-link" href="index.php?view=history">View full history <span aria-hidden="true">→</span></a></div>
                    <?php if (count($transactions) === 0): ?>
                        <div class="empty-state"><span class="empty-icon">⌁</span><strong>No activity yet</strong><p>Add a borrower and record a debt to get started.</p><a class="text-link" href="index.php?view=borrowers">Add your first borrower →</a></div>
                    <?php else: ?>
                        <div class="table-wrap"><table><thead><tr><th>ACTIVITY</th><th>BORROWER</th><th>DATE</th><th>DESCRIPTION</th><th class="align-right">AMOUNT</th></tr></thead><tbody>
                        <?php foreach (array_slice($transactions, 0, 6) as $transaction): ?>
                            <tr><td><span class="type-mark <?= $transaction['type'] === 'Payment' ? 'type-payment' : 'type-debt' ?>"><?= $transaction['type'] === 'Payment' ? '↓' : '↑' ?></span><?= h($transaction['type']) ?></td><td class="strong-cell"><?= h($transaction['name']) ?></td><td><?= h($transaction['date']) ?></td><td class="muted"><?= h($transaction['description'] ?: '—') ?></td><td class="align-right strong-cell"><?= h(money($transaction['amount_cents'])) ?></td></tr>
                        <?php endforeach; ?>
                        </tbody></table></div>
                    <?php endif; ?>
                </section>
                <section class="quick-actions"><div><span class="quick-icon">♙</span><div><strong>Manage borrowers</strong><p class="muted">Keep contact details up to date.</p></div><a href="index.php?view=borrowers" class="text-link">Open →</a></div><div><span class="quick-icon quick-icon-green">⇄</span><div><strong>Track repayments</strong><p class="muted">Record full or partial payments.</p></div><a href="index.php?view=debts" class="text-link">Open →</a></div></section>

            <?php elseif ($view === 'borrowers'): ?>
                <section class="content-grid">
                    <div class="panel form-panel">
                        <div class="panel-heading"><div><h2><?= $editingBorrower ? 'Edit borrower' : 'Add a borrower' ?></h2><p class="muted"><?= $editingBorrower ? 'Update this borrower’s details.' : 'Save contact details for a new borrower.' ?></p></div></div>
                        <?php if ($editingBorrower): ?>
                            <form method="post" class="stack-form">
                                <?= csrfField() ?><input type="hidden" name="action" value="borrower_update"><input type="hidden" name="id" value="<?= h($editingBorrower['id']) ?>">
                                <label>Full name<input name="name" required maxlength="120" value="<?= h($editingBorrower['name']) ?>"></label>
                                <label>Phone<input name="phone" maxlength="40" value="<?= h($editingBorrower['phone'] ?? '') ?>"></label>
                                <label>Email<input type="email" name="email" maxlength="190" value="<?= h($editingBorrower['email'] ?? '') ?>"></label>
                                <label>Address<textarea name="address" rows="3" maxlength="500"><?= h($editingBorrower['address'] ?? '') ?></textarea></label>
                                <div class="form-actions"><button class="button button-primary" type="submit">Save changes</button><a class="button button-quiet" href="index.php?view=borrowers">Cancel</a></div>
                            </form>
                        <?php else: ?>
                            <form method="post" class="stack-form">
                                <?= csrfField() ?><input type="hidden" name="action" value="borrower_add">
                                <label>Full name<input name="name" required maxlength="120" placeholder="e.g. Alex Morgan"></label>
                                <label>Phone<input name="phone" maxlength="40" placeholder="Optional"></label>
                                <label>Email<input type="email" name="email" maxlength="190" placeholder="Optional"></label>
                                <label>Address<textarea name="address" rows="3" maxlength="500" placeholder="Optional"></textarea></label>
                                <button class="button button-primary button-full" type="submit">Add borrower</button>
                            </form>
                        <?php endif; ?>
                    </div>
                    <div class="panel list-panel">
                        <div class="panel-heading"><div><h2>Borrower directory</h2><p class="muted"><?= count($borrowers) ?> borrower<?= count($borrowers) === 1 ? '' : 's' ?> in your ledger</p></div>
                            <form method="get" class="search-form"><input type="hidden" name="view" value="borrowers"><input type="search" name="q" value="<?= h($search) ?>" placeholder="Search borrowers"><button class="button button-quiet" type="submit">Search</button></form>
                        </div>
                        <?php
                        $filteredBorrowers = array_values(array_filter($borrowers, static function ($borrower) use ($search): bool {
                            if ($search === '') {
                                return true;
                            }
                            $haystack = implode(' ', [(string)($borrower['name'] ?? ''), (string)($borrower['phone'] ?? ''), (string)($borrower['email'] ?? '')]);
                            return stripos($haystack, $search) !== false;
                        }));
                        ?>
                        <?php if (!$filteredBorrowers): ?><div class="empty-state"><strong>No borrowers found</strong><p>Try a different search or add a new borrower.</p></div>
                        <?php else: ?>
                            <div class="table-wrap"><table><thead><tr><th>BORROWER</th><th>CONTACT</th><th>ACTIVE BALANCE</th><th class="align-right">ACTIONS</th></tr></thead><tbody>
                            <?php foreach ($filteredBorrowers as $borrower):
                                $balance = 0; $linked = false;
                                foreach ($debts as $debt) {
                                    if (($debt['borrower_id'] ?? '') === $borrower['id']) { $linked = true; $balance += debtBalance($debt); }
                                }
                            ?>
                                <tr><td><strong class="strong-cell"><?= h($borrower['name']) ?></strong><small class="table-sub"><?= count(array_filter($debts, static function ($debt) use ($borrower): bool { return ($debt['borrower_id'] ?? '') === $borrower['id']; })) ?> debt record(s)</small></td>
                                    <td><?= h($borrower['phone'] ?? '—') ?><small class="table-sub"><?= h($borrower['email'] ?? '') ?></small></td>
                                    <td class="strong-cell"><?= h(money($balance)) ?></td>
                                    <td class="align-right actions-cell"><a class="small-link" href="index.php?view=borrowers&amp;edit=<?= h($borrower['id']) ?>">Edit</a>
                                        <?php if (!$linked): ?><form method="post" class="inline-form"><?= csrfField() ?><input type="hidden" name="action" value="borrower_delete"><input type="hidden" name="id" value="<?= h($borrower['id']) ?>"><button class="small-link danger-link" type="submit">Delete</button></form><?php else: ?><span class="small-muted">History saved</span><?php endif; ?>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                            </tbody></table></div>
                        <?php endif; ?>
                    </div>
                </section>

            <?php elseif ($view === 'debts'): ?>
                <section class="content-grid debt-grid">
                    <div class="panel form-panel" id="record-debt">
                        <div class="panel-heading"><div><h2>Record a debt</h2><p class="muted">Add a new borrowing record.</p></div></div>
                        <?php if (!$borrowers): ?><div class="inline-notice">Add a borrower before recording a debt. <a class="text-link" href="index.php?view=borrowers">Add borrower →</a></div>
                        <?php else: ?>
                            <form method="post" class="stack-form">
                                <?= csrfField() ?><input type="hidden" name="action" value="debt_add">
                                <label>Borrower<select name="borrower_id" required><option value="">Select a borrower</option><?php foreach ($borrowers as $borrower): ?><option value="<?= h($borrower['id']) ?>"><?= h($borrower['name']) ?></option><?php endforeach; ?></select></label>
                                <div class="form-row"><label>Amount<input name="amount" inputmode="decimal" placeholder="0.00" required></label><label>Date<input type="date" name="date" value="<?= h(date('Y-m-d')) ?>" required></label></div>
                                <label>Description<textarea name="description" rows="3" maxlength="1000" placeholder="What was the debt for?"></textarea></label>
                                <button class="button button-primary button-full" type="submit">Save debt record</button>
                            </form>
                        <?php endif; ?>
                        <div class="divider"></div>
                        <h3>Import debt records</h3><p class="muted small-copy">CSV columns: borrower_name, amount, date, description. Names must match existing borrowers.</p>
                        <form method="post" enctype="multipart/form-data" class="import-form">
                            <?= csrfField() ?><input type="hidden" name="action" value="csv_import">
                            <input type="file" name="csv_file" accept=".csv,text/csv" required>
                            <button class="button button-quiet" type="submit">Import CSV</button>
                        </form>
                        <a class="text-link download-link" href="index.php?export=debts">↓ Export all debts to CSV</a>
                    </div>
                    <div class="panel list-panel">
                        <div class="panel-heading"><div><h2>Debt records</h2><p class="muted">Track balances and record payments.</p></div></div>
                        <form method="get" class="filter-form"><input type="hidden" name="view" value="debts"><input type="search" name="q" value="<?= h($search) ?>" placeholder="Search borrower or description"><select name="status"><option value="">All statuses</option><?php foreach (['Unpaid', 'Partially paid', 'Paid'] as $status): ?><option value="<?= h($status) ?>" <?= $statusFilter === $status ? 'selected' : '' ?>><?= h($status) ?></option><?php endforeach; ?></select><button class="button button-quiet" type="submit">Filter</button></form>
                        <?php
                        $filteredDebts = array_values(array_filter($debts, static function ($debt) use ($borrowers, $search, $statusFilter): bool {
                            $matchesStatus = $statusFilter === '' || debtStatus($debt) === $statusFilter;
                            $haystack = borrowerName($borrowers, (string)($debt['borrower_id'] ?? '')) . ' ' . (string)($debt['description'] ?? '');
                            return $matchesStatus && ($search === '' || stripos($haystack, $search) !== false);
                        }));
                        usort($filteredDebts, static function ($a, $b): int { return strcmp((string)$b['date'], (string)$a['date']); });
                        ?>
                        <?php if (!$filteredDebts): ?><div class="empty-state"><strong>No debt records found</strong><p>Record a debt or adjust your filters.</p></div>
                        <?php else: ?>
                            <div class="table-wrap"><table><thead><tr><th>BORROWER / DATE</th><th>STATUS</th><th>ORIGINAL</th><th>BALANCE</th><th>PAYMENT</th></tr></thead><tbody>
                            <?php foreach ($filteredDebts as $debt): $balance = debtBalance($debt); $status = debtStatus($debt); ?>
                                <tr>
                                    <td><strong class="strong-cell"><?= h(borrowerName($borrowers, (string)$debt['borrower_id'])) ?></strong><small class="table-sub"><?= h($debt['date']) ?> · <?= h($debt['description'] ?: 'No description') ?></small></td>
                                    <td><span class="badge badge-<?= $status === 'Paid' ? 'paid' : ($status === 'Unpaid' ? 'unpaid' : 'partial') ?>"><?= h($status) ?></span></td>
                                    <td><?= h(money((int)$debt['amount_cents'])) ?><small class="table-sub">Paid <?= h(money(debtPaid($debt))) ?></small></td>
                                    <td class="strong-cell"><?= h(money($balance)) ?></td>
                                    <td><?php if ($balance > 0): ?><details class="payment-details"><summary>＋ Payment</summary><form method="post" class="payment-form"><?= csrfField() ?><input type="hidden" name="action" value="payment_add"><input type="hidden" name="debt_id" value="<?= h($debt['id']) ?>"><input name="amount" inputmode="decimal" placeholder="Amount" required><input type="date" name="date" value="<?= h(date('Y-m-d')) ?>" required><input name="note" maxlength="500" placeholder="Note (optional)"><button class="button button-primary button-small" type="submit">Save</button></form></details><?php else: ?><span class="paid-label">Settled ✓</span><?php endif; ?></td>
                                </tr>
                            <?php endforeach; ?>
                            </tbody></table></div>
                        <?php endif; ?>
                    </div>
                </section>

            <?php else: ?>
                <section class="panel">
                    <div class="panel-heading"><div><h2>All transactions</h2><p class="muted">Every borrowing and payment entry, newest first.</p></div><a class="button button-quiet" href="index.php?export=debts">Export debts CSV</a></div>
                    <form method="get" class="search-form history-search"><input type="hidden" name="view" value="history"><input type="search" name="q" value="<?= h($search) ?>" placeholder="Search borrower, activity, or description"><button class="button button-quiet" type="submit">Search</button></form>
                    <?php
                    $filteredTransactions = array_values(array_filter($transactions, static function ($transaction) use ($search): bool {
                        return $search === '' || stripos($transaction['name'] . ' ' . $transaction['type'] . ' ' . $transaction['description'], $search) !== false;
                    }));
                    ?>
                    <?php if (!$filteredTransactions): ?><div class="empty-state"><strong>No transactions found</strong><p>Transactions will appear here as debts and payments are recorded.</p></div>
                    <?php else: ?>
                        <div class="table-wrap"><table><thead><tr><th>ACTIVITY</th><th>BORROWER</th><th>DATE</th><th>DESCRIPTION</th><th class="align-right">AMOUNT</th></tr></thead><tbody>
                        <?php foreach ($filteredTransactions as $transaction): ?>
                            <tr><td><span class="type-mark <?= $transaction['type'] === 'Payment' ? 'type-payment' : 'type-debt' ?>"><?= $transaction['type'] === 'Payment' ? '↓' : '↑' ?></span><?= h($transaction['type']) ?></td><td class="strong-cell"><?= h($transaction['name']) ?></td><td><?= h($transaction['date']) ?></td><td class="muted"><?= h($transaction['description'] ?: '—') ?></td><td class="align-right strong-cell"><?= h(money($transaction['amount_cents'])) ?></td></tr>
                        <?php endforeach; ?>
                        </tbody></table></div>
                    <?php endif; ?>
                </section>
            <?php endif; ?>
            <footer class="page-footer">Listang Ledger <span>·</span> Admin-only local records</footer>
        </main>
    </div>
<?php endif; ?>
</body>
</html>
