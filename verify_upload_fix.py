#!/usr/bin/env python3
"""
CyberSentinel Upload Fix Verification Script
Tests the upload endpoint to ensure the 500 error is resolved
"""

import requests
import json
import sys

def test_upload_endpoint():
    """Test various upload scenarios to verify the fix"""
    
    base_url = "http://127.0.0.1:5000"
    
    print("🔍 CyberSentinel Upload Endpoint Verification")
    print("=" * 50)
    
    # Test 1: System Status
    print("\n1. Testing system status...")
    try:
        response = requests.get(f"{base_url}/api/status", timeout=5)
        if response.status_code == 200:
            print("✅ System status: OK")
        else:
            print(f"❌ System status: {response.status_code}")
            return False
    except Exception as e:
        print(f"❌ System status failed: {e}")
        return False
    
    # Test 2: Simple CSV Upload
    print("\n2. Testing simple CSV upload...")
    simple_csv = """Destination Port,Flow Duration,Total Fwd Packets,Total Backward Packets,Flow Bytes/s,SYN Flag Count
80,2000,10,5,50000,1
443,1500,8,4,75000,2
22,800,5,3,20000,1"""
    
    try:
        files = {'file': ('simple.csv', simple_csv, 'text/csv')}
        response = requests.post(f"{base_url}/api/upload", files=files, timeout=10)
        
        if response.status_code == 200:
            result = response.json()
            print(f"✅ Simple CSV: {result['analysed_rows']} rows analyzed")
            print(f"   Attacks found: {result['summary']['attacks']}")
        else:
            print(f"❌ Simple CSV failed: {response.status_code} - {response.text}")
            return False
    except Exception as e:
        print(f"❌ Simple CSV error: {e}")
        return False
    
    # Test 3: Complex CSV Upload
    print("\n3. Testing complex CSV upload...")
    complex_csv = """Destination Port,Flow Duration,Total Fwd Packets,Total Backward Packets,Total Length of Fwd Packets,Total Length of Bwd Packets,Fwd Packet Length Max,Fwd Packet Length Min,Fwd Packet Length Mean,Bwd Packet Length Mean,Flow Bytes/s,Flow Packets/s,Flow IAT Mean,Flow IAT Std,Fwd IAT Mean,Bwd IAT Mean,Fwd PSH Flags,SYN Flag Count,ACK Flag Count
80,100000,1000,500,500000,400000,1500,500,1200,800,5000000,1000,100,200,150,180,50,100,500,200
443,75000,800,400,400000,320000,1200,400,1000,640,3750000,800,125,175,125,150,40,80,400,160
22,3000,8,5,1600,1200,200,150,200,240,24000,2.7,375,125,150,150,0,10,3,2"""
    
    try:
        files = {'file': ('complex.csv', complex_csv, 'text/csv')}
        response = requests.post(f"{base_url}/api/upload", files=files, timeout=15)
        
        if response.status_code == 200:
            result = response.json()
            print(f"✅ Complex CSV: {result['analysed_rows']} rows analyzed")
            print(f"   Attack types: {list(result['summary']['by_label'].keys())}")
        else:
            print(f"❌ Complex CSV failed: {response.status_code} - {response.text}")
            return False
    except Exception as e:
        print(f"❌ Complex CSV error: {e}")
        return False
    
    # Test 4: Edge Case - Empty File
    print("\n4. Testing edge case - empty file...")
    try:
        files = {'file': ('empty.csv', '', 'text/csv')}
        response = requests.post(f"{base_url}/api/upload", files=files, timeout=10)
        
        if response.status_code == 422:
            print("✅ Empty file: Correctly rejected (422)")
        else:
            print(f"❌ Empty file: Unexpected response {response.status_code}")
            return False
    except Exception as e:
        print(f"❌ Empty file error: {e}")
        return False
    
    # Test 5: Edge Case - Malformed CSV
    print("\n5. Testing edge case - malformed CSV...")
    malformed_csv = """col1,col2,col3
value1,value2
value1,value2,value3,value4"""
    
    try:
        files = {'file': ('malformed.csv', malformed_csv, 'text/csv')}
        response = requests.post(f"{base_url}/api/upload", files=files, timeout=10)
        
        if response.status_code == 200:
            print("✅ Malformed CSV: Handled gracefully")
        else:
            print(f"❌ Malformed CSV failed: {response.status_code} - {response.text}")
            return False
    except Exception as e:
        print(f"❌ Malformed CSV error: {e}")
        return False
    
    print("\n" + "=" * 50)
    print("🎉 ALL TESTS PASSED! Upload endpoint is working correctly.")
    print("✅ The 500 Server Error has been resolved.")
    return True

if __name__ == "__main__":
    success = test_upload_endpoint()
    sys.exit(0 if success else 1)
