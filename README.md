# Listang Ledger

A single-admin borrowing and payment tracker for a local PHP server. Borrowers do not sign in; all application data is stored as JSON files in `storage/`.

## Run with XAMPP

1. Copy the project folder into XAMPP's `htdocs` directory.
2. Start Apache in the XAMPP Control Panel.
3. Open `http://localhost/Listang/` (change `Listang` if you renamed the folder).
4. On first visit, create the administrator account. Use a unique password of at least 12 characters.
5. Sign in to manage borrowers, record debts and payments, and review transaction history.

The `storage` directory must be writable by PHP. Its `.htaccess` file blocks direct web access to the JSON data. Keep backups of `storage/admin.json`, `storage/borrowers.json`, and `storage/debts.json` in a safe location.

## CSV import and export

From **Debts & payments**, export all debt records as CSV or import a CSV containing these columns in this order:

```csv
borrower_name,amount,date,description
Alex Morgan,1250.00,2026-03-10,Personal loan
```

The borrower name must match exactly one existing borrower (case-insensitive). Imports are limited to 1,000 records and 2 MB per file. Imports add new debt records; exported payment totals and balances are informational and are not imported as payments.

## Notes

- Requires PHP 7.4 or newer with standard PHP extensions enabled.
- The admin password is stored using PHP's password hashing API.
- This app is intended for a local server. It does not provide borrower accounts, online payments, or automated reminders.
