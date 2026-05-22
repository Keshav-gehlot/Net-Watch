#!/usr/bin/env pwsh
# NetWatcher Admin Access Script
# This script provides elevated system access for NetWatcher operations

param(
    [Parameter(Mandatory = $true)]
    [ValidateSet(
        "get-interfaces", "get-services", "get-system-info", "get-firewall-rules",
        "start-service", "stop-service", "add-firewall-rule", "remove-firewall-rule",
        "start-capture", "stop-capture", "test-admin"
    )]
    [string]$Action,
    
    [string]$ServiceName,
    [string]$RuleName,
    [string]$Direction,
    [string]$RuleAction,
    [string]$Protocol,
    [string]$LocalPort,
    [string]$RemoteAddress,
    [string]$Description,
    [string]$InterfaceName,
    [string]$OutputPath
)

# Import the NetWatcher Admin module
$scriptPath = Split-Path -Parent $MyInvocation.MyCommand.Path
Import-Module "$scriptPath\NetWatcherAdmin.psm1" -Force

try {
    switch ($Action) {
        "test-admin" {
            if (Test-Administrator) {
                Write-Output '{"status":"success","admin":true,"message":"Running with administrator privileges"}'
            } else {
                Write-Output '{"status":"error","admin":false,"message":"Administrator privileges required"}'
            }
        }
        
        "get-interfaces" {
            $result = Get-NetWatcherNetworkInterfaces
            Write-Output $result
        }
        
        "get-services" {
            $result = Get-NetWatcherServices
            Write-Output $result
        }
        
        "get-system-info" {
            $result = Get-NetWatcherSystemInfo
            Write-Output $result
        }
        
        "get-firewall-rules" {
            $result = Get-NetWatcherFirewallRules
            Write-Output $result
        }
        
        "start-service" {
            if (-not $ServiceName) {
                throw "ServiceName parameter is required for start-service action"
            }
            $success = Start-NetWatcherService -ServiceName $ServiceName
            Write-Output "{`"status`":`"$(if($success){'success'}else{'error'})`",`"service`":`"$ServiceName`",`"action`":`"start`"}"
        }
        
        "stop-service" {
            if (-not $ServiceName) {
                throw "ServiceName parameter is required for stop-service action"
            }
            $success = Stop-NetWatcherService -ServiceName $ServiceName
            Write-Output "{`"status`":`"$(if($success){'success'}else{'error'})`",`"service`":`"$ServiceName`",`"action`":`"stop`"}"
        }
        
        "add-firewall-rule" {
            if (-not $RuleName -or -not $Direction -or -not $RuleAction) {
                throw "RuleName, Direction, and RuleAction parameters are required for add-firewall-rule action"
            }
            
            $params = @{
                RuleName = $RuleName
                Direction = $Direction
                Action = $RuleAction
            }
            
            if ($Protocol) { $params.Protocol = $Protocol }
            if ($LocalPort) { $params.LocalPort = $LocalPort }
            if ($RemoteAddress) { $params.RemoteAddress = $RemoteAddress }
            if ($Description) { $params.Description = $Description }
            
            $success = Add-NetWatcherFirewallRule @params
            Write-Output "{`"status`":`"$(if($success){'success'}else{'error'})`",`"rule`":`"$RuleName`",`"action`":`"add`"}"
        }
        
        "remove-firewall-rule" {
            if (-not $RuleName) {
                throw "RuleName parameter is required for remove-firewall-rule action"
            }
            $success = Remove-NetWatcherFirewallRule -RuleName $RuleName
            Write-Output "{`"status`":`"$(if($success){'success'}else{'error'})`",`"rule`":`"$RuleName`",`"action`":`"remove`"}"
        }
        
        "start-capture" {
            $params = @{}
            if ($InterfaceName) { $params.InterfaceName = $InterfaceName }
            if ($OutputPath) { $params.OutputPath = $OutputPath }
            
            $success = Enable-NetWatcherPacketCapture @params
            Write-Output "{`"status`":`"$(if($success){'success'}else{'error'})`",`"action`":`"start-capture`"}"
        }
        
        "stop-capture" {
            $success = Disable-NetWatcherPacketCapture
            Write-Output "{`"status`":`"$(if($success){'success'}else{'error'})`",`"action`":`"stop-capture`"}"
        }
        
        default {
            throw "Unknown action: $Action"
        }
    }
    
    exit 0
}
catch {
    $errorMessage = $_.Exception.Message -replace '"', '\"'
    Write-Output "{`"status`":`"error`",`"message`":`"$errorMessage`"}"
    exit 1
}