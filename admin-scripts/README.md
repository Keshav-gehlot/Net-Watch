# NetWatcher Admin System Access

This directory contains PowerShell scripts and modules that provide elevated system access for NetWatcher operations. These scripts require administrator privileges to function properly.

## Files

### NetWatcherAdmin.psm1
PowerShell module containing admin functions for system management.

### admin-access.ps1
Main script that provides a command-line interface to admin functions. This script is called by the NetWatcher backend API.

## Functions Available

### Network Management
- `Get-NetWatcherNetworkInterfaces` - Get detailed network interface information
- `Enable-NetWatcherPacketCapture` - Start network packet capture
- `Disable-NetWatcherPacketCapture` - Stop network packet capture

### Service Management
- `Get-NetWatcherServices` - Get status of system services
- `Start-NetWatcherService` - Start a system service
- `Stop-NetWatcherService` - Stop a system service

### System Information
- `Get-NetWatcherSystemInfo` - Get comprehensive system information including CPU, memory, disk usage

### Firewall Management
- `Get-NetWatcherFirewallRules` - Get Windows Firewall rules
- `Add-NetWatcherFirewallRule` - Add a new firewall rule
- `Remove-NetWatcherFirewallRule` - Remove an existing firewall rule

## Usage from Backend API

The backend Flask application can call these scripts using subprocess:

```python
import subprocess
import json

def call_admin_script(action, **kwargs):
    cmd = ["pwsh", "-ExecutionPolicy", "Bypass", "-File", 
           "admin-scripts/admin-access.ps1", "-Action", action]
    
    for key, value in kwargs.items():
        if value:
            cmd.extend([f"-{key}", str(value)])
    
    result = subprocess.run(cmd, capture_output=True, text=True)
    
    if result.returncode == 0:
        return json.loads(result.stdout)
    else:
        return {"status": "error", "message": result.stderr}

# Examples:
interfaces = call_admin_script("get-interfaces")
services = call_admin_script("get-services")
system_info = call_admin_script("get-system-info")
```

## Usage from Command Line

```powershell
# Test admin privileges
.\admin-access.ps1 -Action test-admin

# Get network interfaces
.\admin-access.ps1 -Action get-interfaces

# Get system services
.\admin-access.ps1 -Action get-services

# Start a service
.\admin-access.ps1 -Action start-service -ServiceName "Dnscache"

# Get system information
.\admin-access.ps1 -Action get-system-info

# Get firewall rules
.\admin-access.ps1 -Action get-firewall-rules

# Add firewall rule
.\admin-access.ps1 -Action add-firewall-rule -RuleName "Block Suspicious IP" -Direction "Inbound" -RuleAction "Block" -RemoteAddress "192.168.1.100"

# Start packet capture
.\admin-access.ps1 -Action start-capture -InterfaceName "Ethernet" -OutputPath "C:\temp\capture.etl"
```

## Security Considerations

1. **Administrator Privileges**: All scripts require administrator privileges to access system-level functions.

2. **Execution Policy**: Scripts may require setting PowerShell execution policy:
   ```powershell
   Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
   ```

3. **Access Control**: The backend should validate all requests before calling admin scripts.

4. **Logging**: All admin operations should be logged for security auditing.

## Backend Integration

To integrate with the Flask backend, add admin endpoints that call these scripts:

```python
from flask import Flask, request, jsonify
import subprocess
import json
import os

@app.route('/admin/services', methods=['GET'])
def get_services():
    try:
        result = call_admin_script("get-services")
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/admin/services/<service_name>/start', methods=['POST'])
def start_service(service_name):
    try:
        result = call_admin_script("start-service", ServiceName=service_name)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500
```

## Error Handling

All functions include proper error handling and return JSON responses with status indicators:

- `{"status": "success", ...}` - Operation completed successfully
- `{"status": "error", "message": "..."}` - Operation failed with error message

## Troubleshooting

1. **Access Denied**: Ensure PowerShell is running as Administrator
2. **Execution Policy**: Set appropriate execution policy for PowerShell scripts
3. **Module Import**: Ensure NetWatcherAdmin.psm1 is in the same directory as admin-access.ps1
4. **Permissions**: Some operations may require additional Windows permissions beyond administrator