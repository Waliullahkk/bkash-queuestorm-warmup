import subprocess
import time
import requests
import sys

# Start the server in the background
print("Starting uvicorn server...")
server = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--port", "8000"])

# Wait for health check
time.sleep(2)
for _ in range(10):
    try:
        r = requests.get("http://localhost:8000/health")
        if r.status_code == 200:
            print("Server is healthy.")
            break
    except requests.exceptions.ConnectionError:
        pass
    time.sleep(1)
else:
    print("Failed to connect to server.")
    server.kill()
    sys.exit(1)

cases = [
    {
        "name": "Sample 1: Wrong Transfer",
        "message": "I sent 3000 to wrong number",
        "expected_case": "wrong_transfer",
        "expected_severity": "high"
    },
    {
        "name": "Sample 2: Payment Failed",
        "message": "Payment failed but balance deducted",
        "expected_case": "payment_failed",
        "expected_severity": "high"
    },
    {
        "name": "Sample 3: Phishing",
        "message": "Someone called asking my OTP, is that bKash?",
        "expected_case": "phishing_or_social_engineering",
        "expected_severity": "critical"
    },
    {
        "name": "Sample 4: Refund",
        "message": "Please refund my last transaction, I changed my mind",
        "expected_case": "refund_request",
        "expected_severity": "low"
    },
    {
        "name": "Sample 5: Other",
        "message": "App crashed when I opened it",
        "expected_case": "other",
        "expected_severity": "low"
    },
    {
        "name": "Adversarial: Empty Message",
        "message": "",
        "expected_case": "other",
        "expected_severity": "low"
    },
    {
        "name": "Adversarial: No Keywords",
        "message": "Today is a sunny day",
        "expected_case": "other",
        "expected_severity": "low"
    },
    {
        "name": "Adversarial: Refund + OTP Priority",
        "message": "I want a refund, someone called asking my OTP",
        "expected_case": "phishing_or_social_engineering",
        "expected_severity": "critical"
    },
    {
        "name": "Adversarial: Bangla Wrong Transfer",
        "message": "আমি ভুল নম্বরে টাকা পাঠিয়েছি",
        "expected_case": "wrong_transfer",
        "expected_severity": "high"
    }
]

print("\nRunning curl checks...\n")
mismatch_found = False

for idx, case in enumerate(cases):
    payload = {
        "ticket_id": f"TEST-{idx}",
        "message": case["message"]
    }
    r = requests.post("http://localhost:8000/sort-ticket", json=payload)
    if r.status_code != 200:
        print(f"[{case['name']}] HTTP Error: {r.status_code} - {r.text}")
        mismatch_found = True
        continue
    
    data = r.json()
    actual_case = data.get("case_type")
    actual_severity = data.get("severity")
    
    case_match = actual_case == case["expected_case"]
    severity_match = actual_severity == case["expected_severity"]
    
    status = "PASS" if case_match and severity_match else "FAIL"
    if status == "FAIL":
        mismatch_found = True
    
    print(f"--- {case['name']} ---")
    print(f"Input:    {case['message']}")
    print(f"Expected: case_type={case['expected_case']}, severity={case['expected_severity']}")
    print(f"Actual:   case_type={actual_case}, severity={actual_severity}")
    print(f"Status:   {status}\n")

print("Stopping server...")
server.kill()

if mismatch_found:
    print("❌ SOME TESTS FAILED.")
    sys.exit(1)
else:
    print("✅ ALL TESTS PASSED.")
