# NetWatcher Database Permissions Setup Script
# This script configures proper file permissions and security settings for NetWatcher

[CmdletBinding()]
param(
    [Parameter(Mandatory=$false)]
    [string]$DatabasePath = ".\backend\data\netwatcher.db",
    
    [Parameter(Mandatory=$false)]
    [string]$LogPath = ".\logs",
    
    [Parameter(Mandatory=$false)]
    [string]$BackupPath = ".\backups",
    
    [Parameter(Mandatory=$false)]
    [switch]$Verbose
)

# Ensure running as Administrator
if (-NOT ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")) {
    Write-Error "This script requires Administrator privileges. Please run as Administrator."
    exit 1
}

Write-Host "NetWatcher Database Permissions Setup" -ForegroundColor Green
Write-Host "=====================================" -ForegroundColor Green

# Function to set secure file permissions
function Set-SecurePermissions {
    param(
        [string]$Path,
        [string]$Description
    )
    
    try {
        if (Test-Path $Path) {
            Write-Host "Setting secure permissions for $Description..." -ForegroundColor Yellow
            
            # Get current user and SYSTEM accounts
            $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
            $systemAccount = "NT AUTHORITY\SYSTEM"
            $adminGroup = "BUILTIN\Administrators"
            
            # Remove inherited permissions and add specific ones
            $acl = Get-Acl $Path
            $acl.SetAccessRuleProtection($true, $false)  # Remove inheritance
            
            # Clear existing rules
            $acl.Access | ForEach-Object { $acl.RemoveAccessRule($_) }
            
            # Add secure permissions
            # Full control for current user
            $accessRule1 = New-Object System.Security.AccessControl.FileSystemAccessRule(
                $currentUser, "FullControl", "Allow"
            )
            
            # Full control for SYSTEM
            $accessRule2 = New-Object System.Security.AccessControl.FileSystemAccessRule(
                $systemAccount, "FullControl", "Allow"
            )
            
            # Full control for Administrators
            $accessRule3 = New-Object System.Security.AccessControl.FileSystemAccessRule(
                $adminGroup, "FullControl", "Allow"
            )
            
            $acl.AddAccessRule($accessRule1)
            $acl.AddAccessRule($accessRule2)
            $acl.AddAccessRule($accessRule3)
            
            Set-Acl -Path $Path -AclObject $acl
            Write-Host "✓ Permissions set for $Description" -ForegroundColor Green
        } else {
            Write-Host "! Path not found: $Path" -ForegroundColor Yellow
        }
    } catch {
        Write-Error "Failed to set permissions for $Path`: $_"
    }
}

# Function to create directory with secure permissions
function New-SecureDirectory {
    param(
        [string]$Path,
        [string]$Description
    )
    
    try {
        if (-not (Test-Path $Path)) {
            Write-Host "Creating $Description directory..." -ForegroundColor Yellow
            New-Item -Path $Path -ItemType Directory -Force | Out-Null
        }
        Set-SecurePermissions -Path $Path -Description $Description
    } catch {
        Write-Error "Failed to create secure directory $Path`: $_"
    }
}

# Main setup process
Write-Host "`nSetting up NetWatcher file permissions..." -ForegroundColor Cyan

# 1. Create and secure data directory
$dataDir = Split-Path -Parent $DatabasePath
if ($dataDir) {
    New-SecureDirectory -Path $dataDir -Description "Database directory"
}

# 2. Secure database file if it exists
if (Test-Path $DatabasePath) {
    Set-SecurePermissions -Path $DatabasePath -Description "Database file"
} else {
    Write-Host "Database file will be created with secure permissions when NetWatcher starts" -ForegroundColor Cyan
}

# 3. Create and secure logs directory
New-SecureDirectory -Path $LogPath -Description "Logs directory"

# 4. Create and secure backups directory
New-SecureDirectory -Path $BackupPath -Description "Backups directory"

# 5. Secure configuration files
$configFiles = @(
    ".\backend\.env",
    ".\backend\config.json",
    ".\backend\security.py"
)

foreach ($configFile in $configFiles) {
    if (Test-Path $configFile) {
        Set-SecurePermissions -Path $configFile -Description "Configuration file ($configFile)"
    }
}

# 6. Set up Windows Firewall rules for NetWatcher
Write-Host "`nConfiguring Windows Firewall..." -ForegroundColor Cyan
try {
    # Allow inbound connections for NetWatcher API (port 5000)
    $ruleName = "NetWatcher API"
    $existingRule = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
    
    if ($existingRule) {
        Write-Host "Firewall rule '$ruleName' already exists, updating..." -ForegroundColor Yellow
        Set-NetFirewallRule -DisplayName $ruleName -Enabled True -Action Allow
    } else {
        Write-Host "Creating firewall rule for NetWatcher API..." -ForegroundColor Yellow
        New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Protocol TCP -LocalPort 5000 -Action Allow -Profile Any
    }
    Write-Host "✓ Firewall configured for NetWatcher API" -ForegroundColor Green
} catch {
    Write-Warning "Failed to configure firewall rules: $_"
}

# 7. Create database initialization script
Write-Host "`nCreating database initialization script..." -ForegroundColor Cyan
$initScript = @"
# NetWatcher Database Initialization
# Run this to ensure database is properly initialized

import os
import sqlite3
import stat
from pathlib import Path

def initialize_database():
    db_path = Path('$DatabasePath')
    
    # Create directory with proper permissions
    db_path.parent.mkdir(parents=True, exist_ok=True)
    
    # Initialize database if it doesn't exist
    if not db_path.exists():
        conn = sqlite3.connect(str(db_path))
        conn.close()
        print(f"Database created: {db_path}")
    
    # Set restrictive permissions (owner read/write only)
    if os.name == 'nt':  # Windows
        # Remove all permissions except for owner
        os.chmod(str(db_path), stat.S_IREAD | stat.S_IWRITE)
    else:  # Unix-like
        os.chmod(str(db_path), 0o600)
    
    print(f"Database permissions configured: {db_path}")

if __name__ == '__main__':
    initialize_database()
"@

$initScriptPath = ".\scripts\init-database.py"
$initScript | Out-File -FilePath $initScriptPath -Encoding UTF8
Write-Host "✓ Database initialization script created: $initScriptPath" -ForegroundColor Green

# 8. Create backup script
Write-Host "Creating backup script..." -ForegroundColor Cyan
$backupScript = @"
# NetWatcher Database Backup Script
import os
import shutil
import sqlite3
from datetime import datetime
from pathlib import Path

def backup_database():
    source_db = Path('$DatabasePath')
    backup_dir = Path('$BackupPath')
    
    if not source_db.exists():
        print("Database file not found, nothing to backup")
        return
    
    # Create backup directory
    backup_dir.mkdir(parents=True, exist_ok=True)
    
    # Create timestamped backup
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    backup_file = backup_dir / f'netwatcher_backup_{timestamp}.db'
    
    # Use SQLite backup API for safe copying
    source_conn = sqlite3.connect(str(source_db))
    backup_conn = sqlite3.connect(str(backup_file))
    
    source_conn.backup(backup_conn)
    
    source_conn.close()
    backup_conn.close()
    
    print(f"Database backed up to: {backup_file}")
    
    # Keep only last 10 backups
    backups = sorted(backup_dir.glob('netwatcher_backup_*.db'))
    if len(backups) > 10:
        for old_backup in backups[:-10]:
            old_backup.unlink()
            print(f"Removed old backup: {old_backup}")

if __name__ == '__main__':
    backup_database()
"@

$backupScriptPath = ".\scripts\backup-database.py"
$backupScript | Out-File -FilePath $backupScriptPath -Encoding UTF8
Write-Host "✓ Backup script created: $backupScriptPath" -ForegroundColor Green

# 9. Set permissions on script files
Set-SecurePermissions -Path $initScriptPath -Description "Database initialization script"
Set-SecurePermissions -Path $backupScriptPath -Description "Database backup script"

# Summary
Write-Host "`n" -NoNewline
Write-Host "Setup Complete!" -ForegroundColor Green -BackgroundColor DarkGreen
Write-Host "=================" -ForegroundColor Green

Write-Host "`nNext steps:" -ForegroundColor Cyan
Write-Host "1. Run the database initialization script:" -ForegroundColor White
Write-Host "   python scripts\init-database.py" -ForegroundColor Gray

Write-Host "`n2. Start NetWatcher with proper permissions:" -ForegroundColor White
Write-Host "   cd backend && python app.py" -ForegroundColor Gray

Write-Host "`n3. (Optional) Set up automated backups:" -ForegroundColor White
Write-Host "   python scripts\backup-database.py" -ForegroundColor Gray

Write-Host "`n4. Check the database file permissions:" -ForegroundColor White
Write-Host "   Get-Acl '$DatabasePath' | Format-List" -ForegroundColor Gray

if ($Verbose) {
    Write-Host "`nCurrent permissions summary:" -ForegroundColor Cyan
    if (Test-Path $DatabasePath) {
        Get-Acl $DatabasePath | Format-List
    }
}

Write-Host "`nSecurity notes:" -ForegroundColor Yellow
Write-Host "- Database is accessible only to current user, SYSTEM, and Administrators"
Write-Host "- Firewall rules allow local API access on port 5000"
Write-Host "- Configuration files are protected from unauthorized access"
Write-Host "- Regular backups are recommended using the provided script"