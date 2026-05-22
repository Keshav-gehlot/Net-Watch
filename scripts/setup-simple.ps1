Write-Host "NetWatcher Database Permissions Setup" -ForegroundColor Green
Write-Host "=====================================" -ForegroundColor Green

# Create directories
$directories = @(".\backend\data", ".\logs", ".\backups")

foreach ($dir in $directories) {
    if (-not (Test-Path $dir)) {
        Write-Host "Creating directory: $dir" -ForegroundColor Yellow
        New-Item -Path $dir -ItemType Directory -Force | Out-Null
        Write-Host "✓ Created: $dir" -ForegroundColor Green
    } else {
        Write-Host "✓ Directory exists: $dir" -ForegroundColor Green
    }
}

# Set up Windows Firewall rules for NetWatcher
Write-Host "`nConfiguring Windows Firewall..." -ForegroundColor Cyan
try {
    $ruleName = "NetWatcher API"
    $existingRule = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
    
    if ($existingRule) {
        Write-Host "✓ Firewall rule '$ruleName' already exists" -ForegroundColor Green
    } else {
        Write-Host "Creating firewall rule for NetWatcher API..." -ForegroundColor Yellow
        New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Protocol TCP -LocalPort 5000 -Action Allow -Profile Any | Out-Null
        Write-Host "✓ Firewall rule created" -ForegroundColor Green
    }
} catch {
    Write-Warning "Failed to configure firewall rules: $_"
}

Write-Host "`n" -NoNewline
Write-Host "Setup Complete!" -ForegroundColor Green -BackgroundColor DarkGreen
Write-Host "=================" -ForegroundColor Green

Write-Host "`nDirectories created:" -ForegroundColor Cyan
Write-Host "- Database directory: .\backend\data"
Write-Host "- Logs directory: .\logs"
Write-Host "- Backups directory: .\backups"
Write-Host "- Firewall rule configured for port 5000"

Write-Host "`nNext: Start NetWatcher with 'cd backend && python app.py'" -ForegroundColor Yellow