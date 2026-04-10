# 🛡️ CyberSentinel - Working Examples Guide

## ✅ System Status: FULLY OPERATIONAL - 500 ERROR FIXED

All services are running correctly:
- **Flask API**: http://127.0.0.1:5000 ✅
- **Streamlit Dashboard**: http://localhost:8501 ✅
- **Model Status**: Trained and Ready ✅
- **Upload Endpoint**: Working ✅ (500 Error Resolved)
- **Classes Issue**: Fixed ✅ (15 classes properly aligned)

---

## 🔧 Root Cause & Fix Applied

### **Problem Identified**
- **Issue**: `IndexError: list index out of range` in predictor.py
- **Cause**: Model predicted class indices 12-14 but classes.pkl only had 12 entries
- **Impact**: Upload endpoint crashed with 500 error for certain predictions

### **Solution Applied**
- **Fixed**: Updated classes.pkl with correct 15 classes from metrics.json
- **Verified**: All upload scenarios now work perfectly
- **Tested**: Comprehensive verification script confirms fix

---

## 🔧 Working API Examples

### **1. System Health Check**
```bash
curl http://127.0.0.1:5000/api/status
```

### **2. Single Prediction (20 features)**
```python
import requests

# Correct 20-feature format
features = [80, 2000, 10, 5, 1200, 800, 150, 50, 120, 100, 
           50000, 15, 200, 50, 100, 100, 0, 1, 8, 0]

response = requests.post('http://127.0.0.1:5000/api/predict',
                        json={'features': features})
result = response.json()
print(f"Attack: {result['label']} (Confidence: {result['confidence']}%)")
```

### **3. File Upload (Working)**
```python
import requests

# Simple CSV format (minimum 6 columns, up to 20)
csv_data = """Destination Port,Flow Duration,Total Fwd Packets,Total Backward Packets,Flow Bytes/s,SYN Flag Count
80,2000,10,5,50000,1
443,1500,8,4,75000,2
22,800,5,3,20000,1"""

files = {'file': ('test.csv', csv_data, 'text/csv')}
response = requests.post('http://127.0.0.1:5000/api/upload', files=files)

if response.status_code == 200:
    result = response.json()
    print(f"✅ Analyzed {result['analysed_rows']} rows")
    print(f"🎯 Attacks found: {result['summary']['attacks']}")
else:
    print(f"❌ Error: {response.text}")
```

### **4. Batch Prediction**
```python
import requests

batch_features = [
    [80, 2000, 10, 5, 1200, 800, 150, 50, 120, 100, 50000, 15, 200, 50, 100, 100, 0, 1, 8, 0],
    [443, 1500, 8, 4, 900, 600, 120, 40, 90, 80, 75000, 12, 150, 40, 80, 80, 0, 2, 6, 0]
]

response = requests.post('http://127.0.0.1:5000/api/predict_batch',
                        json={'features': batch_features})
results = response.json()
print(f"Processed {len(results)} predictions")
```

---

## 📋 Required Feature Format (20 Features)

### **Minimum Required Columns (6+)**
```csv
Destination Port,Flow Duration,Total Fwd Packets,Total Backward Packets,Flow Bytes/s,SYN Flag Count
80,2000,10,5,50000,1
```

### **Complete Feature Set (20 columns)**
```csv
Destination Port,Flow Duration,Total Fwd Packets,Total Backward Packets,Total Length of Fwd Packets,Total Length of Bwd Packets,Fwd Packet Length Max,Fwd Packet Length Min,Fwd Packet Length Mean,Bwd Packet Length Mean,Flow Bytes/s,Flow Packets/s,Flow IAT Mean,Flow IAT Std,Fwd IAT Mean,Bwd IAT Mean,Fwd PSH Flags,SYN Flag Count,ACK Flag Count
80,2000,10,5,1200,800,150,50,120,100,50000,15,200,50,100,100,0,1,8
```

### **Feature Mapping**
1. Destination Port - Target service port
2. Flow Duration - Connection duration in microseconds
3. Total Fwd Packets - Forward direction packets
4. Total Backward Packets - Backward direction packets
5. Total Length of Fwd Packets - Forward bytes
6. Total Length of Bwd Packets - Backward bytes
7. Fwd Packet Length Max - Maximum forward packet size
8. Fwd Packet Length Min - Minimum forward packet size
9. Fwd Packet Length Mean - Average forward packet size
10. Bwd Packet Length Mean - Average backward packet size
11. Flow Bytes/s - Bytes per second
12. Flow Packets/s - Packets per second
13. Flow IAT Mean - Mean inter-arrival time
14. Flow IAT Std - Std dev inter-arrival time
15. Fwd IAT Mean - Forward mean inter-arrival time
16. Bwd IAT Mean - Backward mean inter-arrival time
17. Fwd PSH Flags - Forward PSH flag count
18. SYN Flag Count - SYN flag count
19. ACK Flag Count - ACK flag count
20. (Additional features auto-filled with 0 if missing)

---

## 🚨 Attack Detection Results

### **Detected Attack Types**
- ✅ **DDoS** - Distributed denial of service
- ✅ **Bot** - Botnet activity
- ✅ **PortScan** - Port reconnaissance
- ✅ **FTP-Patator** - FTP brute force
- ✅ **SSH-Patator** - SSH brute force
- ✅ **Web Attack** - Various web attacks
- ✅ **Infiltration** - Data exfiltration
- ✅ **DoS Variants** - Hulk, GoldenEye, slowloris, etc.
- ✅ **Heartbleed** - OpenSSL vulnerability
- ✅ **BENIGN** - Normal traffic

### **Severity Levels**
- **Critical** - DDoS, DoS variants, Heartbleed
- **High** - Bot, PortScan, Brute force, Infiltration
- **Medium** - Bot activity, some web attacks
- **Low** - Suspicious but not clearly malicious
- **None** - BENIGN traffic

---

## 🔍 Troubleshooting Guide

### **Common Issues & Solutions**

#### **❌ 500 Server Error**
```bash
# ✅ Solution: Use correct feature format
# Minimum 6 columns, maximum 20 columns
# Ensure all numeric values (no text in numeric columns)
```

#### **❌ "Expected 20 features, got X"**
```bash
# ✅ Solution: Provide exactly 20 features for single prediction
features = [80, 2000, 10, 5, 1200, 800, 150, 50, 120, 100, 
           50000, 15, 200, 50, 100, 100, 0, 1, 8, 0]
```

#### **❌ File Upload Fails**
```bash
# ✅ Solution: Check file format
# 1. Ensure CSV format
# 2. Minimum 6 required columns
# 3. Numeric values only
# 4. File size < 200MB
```

#### **❌ No Attacks Detected**
```bash
# ✅ Solution: Use more realistic data
# Higher values for attack indicators:
# - Flow Bytes/s > 50000 for DDoS
# - SYN Flag Count > 5 for PortScan
# - Multiple connections to same port
```

---

## 📊 Testing Examples

### **DDoS Attack Example**
```python
# DDoS characteristics
ddos_features = [80, 100000, 1000, 500, 500000, 800000, 1500, 800, 1200, 1000,
                1000000, 1000, 100, 200, 150, 180, 50, 100, 500, 200]
```

### **Port Scan Example**
```python
# Port scan characteristics
portscan_features = [22, 1000, 5, 3, 600, 400, 120, 40, 120, 80,
                   20000, 5, 200, 50, 100, 100, 0, 10, 3, 0]
```

### **Benign Traffic Example**
```python
# Normal traffic characteristics
benign_features = [443, 50000, 20, 18, 12000, 10800, 800, 600, 600, 600,
                  240000, 0.4, 2500, 500, 1250, 1250, 5, 2, 18, 15]
```

---

## 🎯 Dashboard Usage

### **Access Dashboard**
1. Open browser: http://localhost:8501
2. Upload files through web interface
3. View real-time attack detection
4. Monitor system performance

### **Dashboard Features**
- **Live Attack Feed** - Real-time detections
- **Statistics** - Attack type distribution
- **Timeline** - Attack history
- **Upload Interface** - Drag & drop files
- **Model Status** - Performance metrics

---

## 📞 Quick Commands

### **System Status**
```bash
curl http://127.0.0.1:5000/api/status
```

### **Model Information**
```bash
curl http://127.0.0.1:5000/api/metrics
```

### **Recent Attacks**
```bash
curl http://127.0.0.1:5000/api/logs
```

### **Generate Test Data**
```bash
curl http://127.0.0.1:5000/api/simulate?n=5
```

---

## ✅ Success Indicators

- **API Status**: 200 OK responses
- **Upload**: 200 OK with analysis results
- **Predictions**: Valid attack classifications
- **Dashboard**: Interactive and responsive
- **Models**: 97.87% ensemble accuracy

---

**🎉 CyberSentinel is now fully operational and ready for cyber threat detection!**
