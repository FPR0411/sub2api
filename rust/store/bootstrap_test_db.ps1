# Test-only fresh-database bootstrap. This is NOT the production migration runner.
param([string]$Psql = $env:SUB2API_PSQL, [int]$Port = 55432)
$ErrorActionPreference = 'Stop'
if (-not $Psql) { throw 'Set SUB2API_PSQL to a PostgreSQL 16+ psql executable' }
if ($Port -lt 1024 -or $Port -gt 65535) { throw 'Invalid local test port' }
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$files = @(Get-ChildItem -LiteralPath (Join-Path $repo 'backend/migrations') -Filter '*.sql' -File | Sort-Object Name)
$count = & $Psql -X -h 127.0.0.1 -p $Port -U postgres -d sub2api_rust_test -Atc "SELECT count(*) FROM information_schema.tables WHERE table_schema='public'"
if ($LASTEXITCODE -ne 0 -or $count.Trim() -ne '0') { throw 'Refusing bootstrap: test database must exist and have an empty public schema' }
$sql = [System.Text.StringBuilder]::new()
[void]$sql.AppendLine('\set ON_ERROR_STOP on')
[void]$sql.AppendLine("SET client_encoding = 'UTF8'; SET timezone = 'UTC'; SET statement_timeout = '60s';")
[void]$sql.AppendLine('CREATE TABLE schema_migrations(filename TEXT PRIMARY KEY, checksum TEXT NOT NULL, applied_at TIMESTAMPTZ NOT NULL DEFAULT now());')
foreach ($file in $files) {
    $text = [System.IO.File]::ReadAllText($file.FullName, [System.Text.Encoding]::UTF8)
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($text.Trim())
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = -join ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') }) } finally { $sha.Dispose() }
    if ($file.Name -notmatch '^[A-Za-z0-9_.-]+\.sql$') { throw 'Unexpected migration filename' }
    $notx = $file.Name.EndsWith('_notx.sql')
    if (-not $notx) { [void]$sql.AppendLine('BEGIN;') }
    [void]$sql.AppendLine($text)
    [void]$sql.AppendLine("INSERT INTO schema_migrations(filename,checksum) VALUES ('$($file.Name)','$hash');")
    if (-not $notx) { [void]$sql.AppendLine('COMMIT;') }
}
# ASCII TEMP path also works with Windows EDB builds whose binary paths must be ASCII.
$output = Join-Path ([System.IO.Path]::GetTempPath()) ('sub2api-rust-bootstrap-' + [guid]::NewGuid().ToString('N') + '.sql')
[System.IO.File]::WriteAllText($output, $sql.ToString(), [System.Text.UTF8Encoding]::new($false))
$env:PGCLIENTENCODING = 'UTF8'
& $Psql -X -q -h 127.0.0.1 -p $Port -U postgres -d sub2api_rust_test -f $output
if ($LASTEXITCODE -ne 0) { throw 'Original migration chain failed; inspect the disposable database before retrying' }
"Applied $($files.Count) unchanged upstream migration files to the local disposable database."
"Bootstrap SQL retained at $output; it contains upstream schema only, no credentials."
