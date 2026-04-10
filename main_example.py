#!/usr/bin/env python3
"""
CyberSentinel - Main Example Code
Core functionality demonstration for cyber threat detection
"""

import requests
import json
import time
from datetime import datetime

class CyberSentinelClient:
    def __init__(self, api_url="http://127.0.0.1:5000"):
        self.api_url = api_url
        self.session = requests.Session()
    
    def check_status(self):
        """Check if CyberSentinel API is running"""
        try:
            response = self.session.get(f"{self.api_url}/api/status", timeout=5)
            if response.status_code == 200:
                status = response.json()
                return {
                    "online": True,
                    "models_ready": status.get("models_ready", False),
                    "message": "CyberSentinel is ready"
                }
            return {"online": False, "message": f"API Error: {response.status_code}"}
        except:
            return {"online": False, "message": "Cannot connect to CyberSentinel"}
    
    def predict_attack(self, features):
        """Predict attack from network flow features (20 features required)"""
        if len(features) != 20:
            return {"error": "Exactly 20 features required"}
        
        try:
            response = self.session.post(
                f"{self.api_url}/api/predict",
                json={"features": features},
                timeout=10
            )
            
            if response.status_code == 200:
                result = response.json()
                return {
                    "success": True,
                    "attack_type": result["label"],
                    "confidence": result["confidence"],
                    "severity": result["severity"]
                }
            else:
                return {"error": f"Prediction failed: {response.text}"}
        except Exception as e:
            return {"error": f"Network error: {str(e)}"}
    
    def upload_file(self, file_path):
        """Upload CSV file for batch analysis"""
        try:
            with open(file_path, 'rb') as f:
                files = {'file': (file_path.split('/')[-1], f, 'text/csv')}
                response = self.session.post(
                    f"{self.api_url}/api/upload",
                    files=files,
                    timeout=60
                )
            
            if response.status_code == 200:
                result = response.json()
                return {
                    "success": True,
                    "analyzed_rows": result["analysed_rows"],
                    "attacks_found": result["summary"]["attacks"],
                    "attack_rate": result["summary"]["attack_rate"],
                    "attack_types": list(result["summary"]["by_label"].keys())
                }
            else:
                return {"error": f"Upload failed: {response.text}"}
        except FileNotFoundError:
            return {"error": "File not found"}
        except Exception as e:
            return {"error": f"Upload error: {str(e)}"}
    
    def get_recent_attacks(self, limit=10):
        """Get recent attack logs"""
        try:
            response = self.session.get(f"{self.api_url}/api/logs?limit={limit}", timeout=5)
            if response.status_code == 200:
                attacks = response.json()
                return {
                    "success": True,
                    "attacks": attacks,
                    "count": len(attacks)
                }
            return {"error": "Failed to fetch attacks"}
        except:
            return {"error": "Network error"}

def main():
    """Main demonstration function"""
    print("=== CyberSentinel Main Example ===")
    print("Cyber Threat Detection System Demo\n")
    
    # Initialize client
    client = CyberSentinelClient()
    
    # 1. Check system status
    print("1. Checking CyberSentinel Status...")
    status = client.check_status()
    if status["online"]:
        print(f"   Status: {status['message']}")
        print(f"   Models Ready: {status['models_ready']}")
    else:
        print(f"   Error: {status['message']}")
        print("   Please start CyberSentinel with: python run.py")
        return
    
    # 2. Single prediction example
    print("\n2. Single Attack Prediction Example...")
    
    # Sample network flow features (20 features)
    sample_features = [
        80,      # Destination Port
        2000,    # Flow Duration (microseconds)
        10,      # Total Fwd Packets
        5,       # Total Backward Packets
        1200,    # Total Length of Fwd Packets
        800,     # Total Length of Bwd Packets
        150,     # Fwd Packet Length Max
        50,      # Fwd Packet Length Min
        120,     # Fwd Packet Length Mean
        100,     # Bwd Packet Length Mean
        50000,   # Flow Bytes/s
        15,      # Flow Packets/s
        200,     # Flow IAT Mean
        50,      # Flow IAT Std
        100,     # Fwd IAT Mean
        100,     # Bwd IAT Mean
        0,       # Fwd PSH Flags
        1,       # SYN Flag Count
        8        # ACK Flag Count
    ]
    
    prediction = client.predict_attack(sample_features)
    if prediction.get("success"):
        print(f"   Attack Type: {prediction['attack_type']}")
        print(f"   Confidence: {prediction['confidence']}%")
        print(f"   Severity: {prediction['severity']}")
    else:
        print(f"   Error: {prediction['error']}")
    
    # 3. Batch prediction example
    print("\n3. Batch Prediction Example...")
    
    # Multiple test cases
    test_cases = [
        # Normal traffic
        [443, 50000, 20, 18, 12000, 10800, 800, 600, 600, 600, 240000, 0.4, 2500, 500, 1250, 1250, 5, 2, 18, 15],
        # Suspicious traffic
        [22, 1000, 5, 3, 600, 400, 120, 40, 120, 80, 20000, 5, 200, 50, 100, 100, 0, 10, 3, 0],
        # Attack-like traffic
        [80, 100000, 1000, 500, 500000, 400000, 1500, 500, 1200, 800, 5000000, 1000, 100, 200, 150, 180, 50, 100, 500, 200]
    ]
    
    attack_count = 0
    for i, features in enumerate(test_cases):
        result = client.predict_attack(features)
        if result.get("success"):
            if result["attack_type"] != "BENIGN":
                attack_count += 1
            print(f"   Test {i+1}: {result['attack_type']} ({result['confidence']}% confidence)")
        else:
            print(f"   Test {i+1}: Error - {result['error']}")
    
    print(f"   Attacks detected: {attack_count}/3 test cases")
    
    # 4. File upload example
    print("\n4. File Upload Example...")
    
    # Create sample CSV file
    sample_csv_content = """Destination Port,Flow Duration,Total Fwd Packets,Total Backward Packets,Flow Bytes/s,SYN Flag Count
80,2000,10,5,50000,1
443,1500,8,4,75000,2
22,800,5,3,20000,1
80,100000,1000,500,5000000,100
443,75000,800,400,4000000,80"""
    
    sample_file = "sample_traffic.csv"
    with open(sample_file, 'w') as f:
        f.write(sample_csv_content)
    
    upload_result = client.upload_file(sample_file)
    if upload_result.get("success"):
        print(f"   Analyzed: {upload_result['analyzed_rows']} rows")
        print(f"   Attacks: {upload_result['attacks_found']}")
        print(f"   Attack Rate: {upload_result['attack_rate']:.1f}%")
        print(f"   Attack Types: {', '.join(upload_result['attack_types'])}")
    else:
        print(f"   Upload Error: {upload_result['error']}")
    
    # 5. Recent attacks
    print("\n5. Recent Attack Logs...")
    
    recent = client.get_recent_attacks(5)
    if recent.get("success"):
        print(f"   Found {recent['count']} recent attacks:")
        for i, attack in enumerate(recent["attacks"]):
            timestamp = attack.get("ts", "Unknown")[:19]
            attack_type = attack.get("label", "Unknown")
            severity = attack.get("severity", "Unknown")
            confidence = attack.get("confidence", 0)
            print(f"   {i+1}. {timestamp} - {attack_type} ({severity}, {confidence:.1f}% confidence)")
    else:
        print(f"   Error: {recent['error']}")
    
    # 6. Summary
    print("\n=== Demo Summary ===")
    print("CyberSentinel features demonstrated:")
    print("  System health monitoring")
    print("  Real-time attack prediction")
    print("  Batch analysis")
    print("  File upload processing")
    print("  Attack log retrieval")
    print("\nCyberSentinel is ready for production use!")
    print(f"Dashboard: http://localhost:8501")
    print(f"API: http://localhost:5000")

if __name__ == "__main__":
    main()
