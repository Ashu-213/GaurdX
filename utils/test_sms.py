import sys
import os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from utils.sms_alert import send_sms

if __name__ == "__main__":
    test_message = "[Test] IntelliGuardAI SMS alert test. If you received this, SMS is working!"
    result = send_sms(test_message)
    print("Test SMS sent:", result)
