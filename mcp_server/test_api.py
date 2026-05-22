#!/usr/bin/env python3
"""
NetWatcher MCP Server Test Script
Demonstrates all available API endpoints
"""

import sys
import os
import json

# Add parent directory for imports
sys.path.insert(0, os.path.dirname(__file__))

from simple_api import NetWatcherMCPAPI

def test_api():
    """Test all MCP API endpoints"""
    print("🧪 NetWatcher MCP API Test Suite")
    print("=" * 50)
    
    api = NetWatcherMCPAPI()
    
    # Test cases
    test_cases = [
        {
            "name": "Server Info",
            "method": "GET",
            "endpoint": "/info",
            "params": {}
        },
        {
            "name": "Recent Packets",
            "method": "GET", 
            "endpoint": "/packets",
            "params": {"limit": 10}
        },
        {
            "name": "Active Threats",
            "method": "GET",
            "endpoint": "/threats", 
            "params": {}
        },
        {
            "name": "Network Statistics",
            "method": "GET",
            "endpoint": "/statistics",
            "params": {}
        },
        {
            "name": "Search Packets by Protocol",
            "method": "GET",
            "endpoint": "/search",
            "params": {"protocol": "TCP", "limit": 5}
        },
        {
            "name": "Threat Summary (24h)",
            "method": "GET", 
            "endpoint": "/threat-summary",
            "params": {"time_period": 24}
        },
        {
            "name": "Analyze Domain",
            "method": "POST",
            "endpoint": "/analyze-domain",
            "params": {"domain": "google.com", "check_reputation": True}
        },
        {
            "name": "Analyze Suspicious Domain", 
            "method": "POST",
            "endpoint": "/analyze-domain",
            "params": {"domain": "suspicious-phishing-site.com"}
        },
        {
            "name": "Export Threats Data",
            "method": "GET",
            "endpoint": "/export", 
            "params": {"data_type": "threats", "limit": 10}
        },
        {
            "name": "Generate Security Report",
            "method": "GET",
            "endpoint": "/report",
            "params": {"report_type": "summary", "time_period": 24}
        }
    ]
    
    # Run tests
    for i, test in enumerate(test_cases, 1):
        print(f"\n🔬 Test {i}: {test['name']}")
        print(f"   {test['method']} {test['endpoint']}")
        if test['params']:
            print(f"   Params: {test['params']}")
        
        try:
            result = api.handle_request(test['method'], test['endpoint'], test['params'])
            
            if result.get('error'):
                print(f"   ❌ Error: {result['error']}")
            else:
                print(f"   ✅ Success")
                
                # Show key results
                if 'success' in result:
                    del result['success']  # Remove success flag for cleaner output
                
                # Show summary of response
                if isinstance(result, dict):
                    for key, value in list(result.items())[:3]:  # First 3 keys
                        if isinstance(value, (list, dict)):
                            print(f"   📊 {key}: {len(value) if isinstance(value, list) else 'object'}")
                        else:
                            print(f"   📊 {key}: {value}")
                    
                    if len(result) > 3:
                        print(f"   📊 ... and {len(result) - 3} more fields")
        
        except Exception as e:
            print(f"   ❌ Exception: {e}")
    
    print(f"\n🎉 Test suite completed!")
    print("\n📝 Summary:")
    print("The NetWatcher MCP server provides the following capabilities:")
    print("✅ Real-time packet analysis")
    print("✅ Threat detection and monitoring") 
    print("✅ Domain security analysis")
    print("✅ Network traffic statistics")
    print("✅ Data export functionality")
    print("✅ Comprehensive security reporting")
    
    print("\n🔌 Integration Options:")
    print("• Use with Claude Desktop or other MCP clients")
    print("• HTTP-like API for custom integrations") 
    print("• Programmatic access to NetWatcher data")
    print("• Real-time cybersecurity monitoring")

def interactive_demo():
    """Interactive demonstration"""
    print("\n🎮 Interactive Demo Mode")
    print("Try these commands:")
    print("  GET:/info")
    print("  GET:/packets") 
    print("  GET:/threats")
    print("  POST:/analyze-domain?domain=example.com")
    print("  GET:/report?report_type=summary")
    print("  (type 'quit' to exit)")
    
    api = NetWatcherMCPAPI()
    
    while True:
        try:
            command = input("\n🔧 Command: ").strip()
            
            if command.lower() in ['quit', 'exit', 'q']:
                break
            
            if ':' not in command:
                print("❌ Use format: method:endpoint or method:endpoint?param=value")
                continue
            
            method, endpoint_with_params = command.split(':', 1)
            method = method.upper()
            
            # Parse parameters
            params = {}
            if '?' in endpoint_with_params:
                endpoint, param_string = endpoint_with_params.split('?', 1)
                for param in param_string.split('&'):
                    if '=' in param:
                        key, value = param.split('=', 1)
                        params[key] = value
            else:
                endpoint = endpoint_with_params
            
            # Execute request
            result = api.handle_request(method, endpoint, params)
            print(json.dumps(result, indent=2, default=str))
            
        except KeyboardInterrupt:
            print("\n👋 Demo ended")
            break
        except Exception as e:
            print(f"❌ Error: {e}")

def main():
    """Main function"""
    if len(sys.argv) > 1 and sys.argv[1] == 'interactive':
        interactive_demo()
    else:
        test_api()

if __name__ == "__main__":
    main()
