# NetWatcher Database Permissions Setup Script
# This script configures proper file permissions and security settings for NetWatcher

[CmdletBinding()]
param(
    [Parameter(Mandatory=$false)]
    [string]$DatabasePath = ".\backend\data\netwatcher.db",
    
    [Parameter(Mandatory=$false)]
    [string]$LogPath = ".\logs",
    
    [Parameter(Mandatory=$false)]
    [string]$BackupPath = ".\backups"
)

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
            
            # Get current user
            $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
            $systemAccount = "NT AUTHORITY\SYSTEM"
            $adminGroup = "BUILTIN\Administrators"
            
            # Get ACL and set secure permissions
            $acl = Get-Acl $Path
            $acl.SetAccessRuleProtection($true, $false)  # Remove inheritance
            
            # Clear existing rules
            $acl.Access | ForEach-Object { $acl.RemoveAccessRule($_) }
            
            # Add secure permissions
            $accessRule1 = New-Object System.Security.AccessControl.FileSystemAccessRule(
                $currentUser, "FullControl", "Allow"
            )
            $accessRule2 = New-Object System.Security.AccessControl.FileSystemAccessRule(
                $systemAccount, "FullControl", "Allow"
            )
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
        Write-Warning "Failed to set permissions for $Path`: $_"
    }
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
        Write-Warning "Failed to create secure directory $Path`: $_"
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
    $ruleName = "NetWatcher API"
    $existingRule = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
    
    if ($existingRule) {
        Write-Host "Firewall rule '$ruleName' already exists" -ForegroundColor Yellow
    } else {
        Write-Host "Creating firewall rule for NetWatcher API..." -ForegroundColor Yellow
        New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Protocol TCP -LocalPort 5000 -Action Allow -Profile Any
    }
    Write-Host "✓ Firewall configured for NetWatcher API" -ForegroundColor Green
} catch {
    Write-Warning "Failed to configure firewall rules: $_"
}

# Summary
Write-Host "`n" -NoNewline
Write-Host "Setup Complete!" -ForegroundColor Green -BackgroundColor DarkGreen
Write-Host "=================" -ForegroundColor Green

Write-Host "`nSecurity setup completed successfully!" -ForegroundColor Cyan
Write-Host "- Database directory permissions configured"
Write-Host "- Logs and backups directories created with secure permissions"
Write-Host "- Configuration files secured"
Write-Host "- Firewall rules configured for API access"

Write-Host "`nNext: Start NetWatcher with 'cd backend && python app.py'" -ForegroundColor Yellow