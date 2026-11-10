# =============================================================================
# SHARUS ANTIVIRUS - PostgreSQL Central Sync Utility (scripts/sync_postgres.ps1)
# -----------------------------------------------------------------------------
# Pulls latest malware signatures from PostgreSQL database into data/threats.db
# so Sharus endpoint scanner always has the latest intelligence.
# =============================================================================

param (
    [string]$DbName = "sharus_db",
    [string]$DbUser = "sharus_admin",
    [string]$Password = "sharus_secure_pass123",
    [string]$DbHost = "localhost",
    [int]$DbPort = 5432
)

if ($Password) {
    $env:PGPASSWORD = $Password
}

$PsqlPath = "C:\Program Files\PostgreSQL\18\bin\psql.exe"
if (-not (Test-Path $PsqlPath)) {
    $Command = Get-Command psql -ErrorAction SilentlyContinue
    if ($Command) {
        $PsqlPath = $Command.Source
    } else {
        Write-Error "PostgreSQL psql.exe was not found. Please ensure PostgreSQL is installed."
        exit 1
    }
}

Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "       Sharus Antivirus <-> PostgreSQL Central Sync Bridge      " -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "Connecting to: $DbUser@${DbHost}:$DbPort/$DbName" -ForegroundColor Yellow

$SqlQuery = "COPY (SELECT sha256_hash || ' ' || threat_name || ' ' || severity FROM threat_signatures ORDER BY id ASC) TO STDOUT;"

try {
    $Signatures = & $PsqlPath -U $DbUser -h $DbHost -p $DbPort -d $DbName -t -c $SqlQuery 2>&1

    if ($LASTEXITCODE -ne 0) {
        Write-Host "[ERROR] Could not connect to PostgreSQL. Make sure the database service is running and credentials are correct." -ForegroundColor Red
        Write-Host "Details: $Signatures" -ForegroundColor DarkRed
        exit 1
    }

    $OutputFile = "data/threats.db"
    $Header = @"
# =============================================================================
# SHARUS ANTIVIRUS - Threat Signature Database (data/threats.db)
# Synchronized from PostgreSQL Central Server on $(Get-Date -Format "yyyy-MM-dd HH:mm:ss")
# Format: <SHA256_HASH> <THREAT_NAME> <SEVERITY>
# =============================================================================

"@

    $Content = $Header + ($Signatures -join "`n")
    Set-Content -Path $OutputFile -Value $Content -Encoding utf8

    $Count = ($Signatures | Where-Object { $_.Trim() -ne "" }).Count
    Write-Host "[SUCCESS] Successfully synchronized $Count signatures from PostgreSQL into $OutputFile!" -ForegroundColor Green
    Write-Host "Sharus engine is now updated with the latest threat intelligence." -ForegroundColor Green
} catch {
    Write-Host "[ERROR] Failed during sync: $_" -ForegroundColor Red
}

