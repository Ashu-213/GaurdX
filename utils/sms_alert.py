from twilio.rest import Client
import sys
import os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
import config
import logging

# Configure logging to suppress verbose Twilio API messages
logging.getLogger('twilio.http_client').setLevel(logging.WARNING)

def send_sms(msg):
    """
    Send SMS alert using Twilio.
    
    Args:
        msg (str): Message to send
        
    Returns:
        bool: True if SMS sent successfully, False otherwise
    """
    if not config.SMS_ENABLED:
        print("[INFO] SMS alerts are disabled in configuration")
        return False
    
    # Check if credentials are configured
    if not config.TWILIO_ACCOUNT_SID or not config.TWILIO_AUTH_TOKEN:
        print("[WARNING] Twilio credentials not configured. Set environment variables.")
        return False
        
    try:
        client = Client(config.TWILIO_ACCOUNT_SID, config.TWILIO_AUTH_TOKEN)
        message = client.messages.create(
            body=msg,
            from_=config.TWILIO_PHONE_NUMBER,
            to=config.TARGET_PHONE_NUMBER
        )
        print(f"[✅] SMS alert sent successfully")
        return True
        
    except Exception as e:
        print(f"[❌] SMS sending failed: {e}")
        return False

def send_threat_alert(threat_type, confidence=None, location="Unknown"):
    """
    Send a formatted threat alert SMS.
    
    Args:
        threat_type (str): Type of threat detected
        confidence (float): Detection confidence (optional)
        location (str): Location of detection (optional)
        
    Returns:
        bool: True if SMS sent successfully, False otherwise
    """
    # Get custom alert message if available
    alert_msg = config.ALERT_MESSAGES.get(threat_type, f"⚠️ {threat_type} detected!")
    
    # Add additional information
    if confidence:
        alert_msg += f"\nConfidence: {confidence:.2f}"
    if location and location != "Unknown":
        alert_msg += f"\nLocation: {location}"
    
    alert_msg += "\n\nIntelliGuardAI Surveillance System"
    
    return send_sms(alert_msg)
