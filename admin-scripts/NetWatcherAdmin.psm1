# NetWatcher Admin System Access Scripts
# This module provides elevated system access functions for NetWatcher

# Check if running as administrator
function Test-Administrator {
    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal $currentUser
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Ensure script is running with admin privileges
function Ensure-AdminRights {
    if (-not (Test-Administrator)) {
        Write-Host "NetWatcher Admin Script requires Administrator privileges!" -ForegroundColor Red
        Write-Host "Please run PowerShell as Administrator and try again." -ForegroundColor Yellow
        exit 1
    }
}

# Get network interface information
function Get-NetWatcherNetworkInterfaces {
    Ensure-AdminRights
    
    Write-Host "Gathering network interface information..." -ForegroundColor Green
    
    $interfaces = Get-NetAdapter | ForEach-Object {
        $adapter = $_
        $ipConfig = Get-NetIPAddress -InterfaceIndex $adapter.InterfaceIndex -ErrorAction SilentlyContinue
        
        [PSCustomObject]@{
            Name = $adapter.Name
            InterfaceDescription = $adapter.InterfaceDescription
            Status = $adapter.Status
            LinkSpeed = if ($adapter.LinkSpeed) { "$([math]::Round($adapter.LinkSpeed / 1MB, 2)) Mbps" } else { "Unknown" }
            MacAddress = $adapter.MacAddress
            IPAddress = ($ipConfig | Where-Object { $_.AddressFamily -eq 'IPv4' }).IPAddress -join ', '
            InterfaceIndex = $adapter.InterfaceIndex
        }
    }
    
    return $interfaces | ConvertTo-Json -Depth 3
}

# Get system services status
function Get-NetWatcherServices {
    Ensure-AdminRights
    
    Write-Host "Checking system services status..." -ForegroundColor Green
    
    $services = @(
        @{ Name = "Winmgmt"; DisplayName = "Windows Management Instrumentation"; Description = "System management service" },
        @{ Name = "EventLog"; DisplayName = "Windows Event Log"; Description = "Event logging service" },
        @{ Name = "Dnscache"; DisplayName = "DNS Client"; Description = "DNS resolution service" },
        @{ Name = "LanmanServer"; DisplayName = "Server"; Description = "File and printer sharing" },
        @{ Name = "LanmanWorkstation"; DisplayName = "Workstation"; Description = "Network connections to remote servers" },
        @{ Name = "MpsSvc"; DisplayName = "Windows Defender Firewall"; Description = "Network security firewall" }
    )
    
    $serviceStatus = $services | ForEach-Object {
        $service = Get-Service -Name $_.Name -ErrorAction SilentlyContinue
        [PSCustomObject]@{
            Name = $_.Name
            DisplayName = $_.DisplayName
            Description = $_.Description
            Status = if ($service) { $service.Status.ToString().ToLower() } else { "not_found" }
            StartType = if ($service) { $service.StartType.ToString().ToLower() } else { "unknown" }
        }
    }
    
    return $serviceStatus | ConvertTo-Json -Depth 3
}

# Start a system service
function Start-NetWatcherService {
    param (
        [Parameter(Mandatory = $true)]
        [string]$ServiceName
    )
    
    Ensure-AdminRights
    
    try {
        Write-Host "Starting service: $ServiceName" -ForegroundColor Yellow
        Start-Service -Name $ServiceName -ErrorAction Stop
        Write-Host "Service $ServiceName started successfully." -ForegroundColor Green
        return $true
    }
    catch {
        Write-Host "Failed to start service $ServiceName`: $($_.Exception.Message)" -ForegroundColor Red
        return $false
    }
}

# Stop a system service
function Stop-NetWatcherService {
    param (
        [Parameter(Mandatory = $true)]
        [string]$ServiceName
    )
    
    Ensure-AdminRights
    
    try {
        Write-Host "Stopping service: $ServiceName" -ForegroundColor Yellow
        Stop-Service -Name $ServiceName -Force -ErrorAction Stop
        Write-Host "Service $ServiceName stopped successfully." -ForegroundColor Green
        return $true
    }
    catch {
        Write-Host "Failed to stop service $ServiceName`: $($_.Exception.Message)" -ForegroundColor Red
        return $false
    }
}

# Get system information
function Get-NetWatcherSystemInfo {
    Ensure-AdminRights
    
    Write-Host "Gathering system information..." -ForegroundColor Green
    
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $computer = Get-CimInstance -ClassName Win32_ComputerSystem
    $processor = Get-CimInstance -ClassName Win32_Processor
    $memory = Get-CimInstance -ClassName Win32_PhysicalMemory | Measure-Object -Property Capacity -Sum
    $disk = Get-CimInstance -ClassName Win32_LogicalDisk | Where-Object { $_.DriveType -eq 3 }
    
    # Performance counters
    $cpuUsage = (Get-Counter '\Processor(_Total)\% Processor Time' -SampleInterval 1 -MaxSamples 1).CounterSamples.CookedValue
    $memoryUsage = [math]::Round(((Get-Counter '\Memory\% Committed Bytes In Use').CounterSamples.CookedValue), 2)
    
    $systemInfo = [PSCustomObject]@{
        OperatingSystem = $os.Caption
        Version = $os.Version
        Architecture = $os.OSArchitecture
        Hostname = $computer.Name
        Domain = $computer.Domain
        TotalMemoryGB = [math]::Round($memory.Sum / 1GB, 2)
        ProcessorName = $processor.Name
        ProcessorCores = $processor.NumberOfCores
        ProcessorLogicalProcessors = $processor.NumberOfLogicalProcessors
        UptimeHours = [math]::Round((Get-Date) - $os.LastBootUpTime).TotalHours, 2)
        CPUUsagePercent = [math]::Round(100 - $cpuUsage, 2)
        MemoryUsagePercent = $memoryUsage
        DiskInfo = $disk | ForEach-Object {
            [PSCustomObject]@{
                Drive = $_.DeviceID
                SizeGB = [math]::Round($_.Size / 1GB, 2)
                FreeSpaceGB = [math]::Round($_.FreeSpace / 1GB, 2)
                UsagePercent = [math]::Round((($_.Size - $_.FreeSpace) / $_.Size) * 100, 2)
            }
        }
    }
    
    return $systemInfo | ConvertTo-Json -Depth 4
}

# Get Windows Firewall rules
function Get-NetWatcherFirewallRules {
    Ensure-AdminRights
    
    Write-Host "Retrieving Windows Firewall rules..." -ForegroundColor Green
    
    $rules = Get-NetFirewallRule | Where-Object { $_.Enabled -eq $true } | Select-Object -First 20 | ForEach-Object {
        $rule = $_
        $portFilter = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule -ErrorAction SilentlyContinue
        $addressFilter = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $rule -ErrorAction SilentlyContinue
        
        [PSCustomObject]@{
            Id = $rule.Name
            DisplayName = $rule.DisplayName
            Direction = $rule.Direction.ToString()
            Action = $rule.Action.ToString()
            Protocol = if ($portFilter) { $portFilter.Protocol } else { "Any" }
            LocalPort = if ($portFilter) { $portFilter.LocalPort -join "," } else { "Any" }
            RemotePort = if ($portFilter) { $portFilter.RemotePort -join "," } else { "Any" }
            LocalAddress = if ($addressFilter) { $addressFilter.LocalAddress -join "," } else { "Any" }
            RemoteAddress = if ($addressFilter) { $addressFilter.RemoteAddress -join "," } else { "Any" }
            Description = $rule.Description
        }
    }
    
    return $rules | ConvertTo-Json -Depth 3
}

# Add a Windows Firewall rule
function Add-NetWatcherFirewallRule {
    param (
        [Parameter(Mandatory = $true)]
        [string]$RuleName,
        
        [Parameter(Mandatory = $true)]
        [ValidateSet("Inbound", "Outbound")]
        [string]$Direction,
        
        [Parameter(Mandatory = $true)]
        [ValidateSet("Allow", "Block")]
        [string]$Action,
        
        [string]$Protocol = "TCP",
        [string]$LocalPort = "Any",
        [string]$RemoteAddress = "Any",
        [string]$Description = "NetWatcher custom rule"
    )
    
    Ensure-AdminRights
    
    try {
        $params = @{
            DisplayName = $RuleName
            Direction = $Direction
            Action = $Action
            Protocol = $Protocol
            Description = $Description
        }
        
        if ($LocalPort -ne "Any") {
            $params.LocalPort = $LocalPort
        }
        
        if ($RemoteAddress -ne "Any") {
            $params.RemoteAddress = $RemoteAddress
        }
        
        New-NetFirewallRule @params -ErrorAction Stop
        Write-Host "Firewall rule '$RuleName' created successfully." -ForegroundColor Green
        return $true
    }
    catch {
        Write-Host "Failed to create firewall rule: $($_.Exception.Message)" -ForegroundColor Red
        return $false
    }
}

# Remove a Windows Firewall rule
function Remove-NetWatcherFirewallRule {
    param (
        [Parameter(Mandatory = $true)]
        [string]$RuleName
    )
    
    Ensure-AdminRights
    
    try {
        Remove-NetFirewallRule -DisplayName $RuleName -ErrorAction Stop
        Write-Host "Firewall rule '$RuleName' removed successfully." -ForegroundColor Green
        return $true
    }
    catch {
        Write-Host "Failed to remove firewall rule: $($_.Exception.Message)" -ForegroundColor Red
        return $false
    }
}

# Enable network packet capture
function Enable-NetWatcherPacketCapture {
    param (
        [string]$InterfaceName = "Ethernet",
        [string]$OutputPath = "C:\temp\netwatcher-capture.etl"
    )
    
    Ensure-AdminRights
    
    try {
        Write-Host "Starting packet capture on interface: $InterfaceName" -ForegroundColor Yellow
        
        # Create output directory if it doesn't exist
        $outputDir = Split-Path $OutputPath
        if (!(Test-Path $outputDir)) {
            New-Item -ItemType Directory -Path $outputDir -Force | Out-Null
        }
        
        # Start netsh trace
        $command = "netsh trace start capture=yes tracefile=$OutputPath provider=Microsoft-Windows-TCPIP"
        Invoke-Expression $command
        
        Write-Host "Packet capture started. Output will be saved to: $OutputPath" -ForegroundColor Green
        return $true
    }
    catch {
        Write-Host "Failed to start packet capture: $($_.Exception.Message)" -ForegroundColor Red
        return $false
    }
}

# Disable network packet capture
function Disable-NetWatcherPacketCapture {
    Ensure-AdminRights
    
    try {
        Write-Host "Stopping packet capture..." -ForegroundColor Yellow
        netsh trace stop
        Write-Host "Packet capture stopped successfully." -ForegroundColor Green
        return $true
    }
    catch {
        Write-Host "Failed to stop packet capture: $($_.Exception.Message)" -ForegroundColor Red
        return $false
    }
}

# Export all functions
Export-ModuleMember -Function *

Write-Host "NetWatcher Admin System Access Module Loaded" -ForegroundColor Cyan
Write-Host "Available functions:" -ForegroundColor White
Write-Host "  - Get-NetWatcherNetworkInterfaces" -ForegroundColor Gray
Write-Host "  - Get-NetWatcherServices" -ForegroundColor Gray
Write-Host "  - Start-NetWatcherService" -ForegroundColor Gray
Write-Host "  - Stop-NetWatcherService" -ForegroundColor Gray
Write-Host "  - Get-NetWatcherSystemInfo" -ForegroundColor Gray
Write-Host "  - Get-NetWatcherFirewallRules" -ForegroundColor Gray
Write-Host "  - Add-NetWatcherFirewallRule" -ForegroundColor Gray
Write-Host "  - Remove-NetWatcherFirewallRule" -ForegroundColor Gray
Write-Host "  - Enable-NetWatcherPacketCapture" -ForegroundColor Gray
Write-Host "  - Disable-NetWatcherPacketCapture" -ForegroundColor Gray