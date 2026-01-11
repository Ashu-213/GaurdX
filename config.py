"""
IntelliGuardAI Configuration
============================

Central configuration file for the IntelliGuardAI surveillance system.
Modify these settings to customize the system behavior.
"""

import os
from pathlib import Path

# Try to import cv2, but don't fail if not available
try:
    import cv2
    CV2_AVAILABLE = True
except ImportError:
    CV2_AVAILABLE = False
    print("[WARNING] OpenCV not available. Some camera features may not work.")

# =============================================================================
# CAMERA SETTINGS
# =============================================================================

# Camera source (0 for default webcam, or IP camera URL)
# Try different values: 0, 1, 2 if camera doesn't work
CAMERA_SOURCE = 0  # Default to 0 for most systems; change if you have multiple cameras

# Camera resolution
CAMERA_WIDTH = 640
CAMERA_HEIGHT = 480
CAMERA_FPS = 30

# =============================================================================
# AI MODEL SETTINGS
# =============================================================================

# YOLO model path (will be downloaded automatically if not present)
MODEL_PATH = "yolov8s.pt"

# Detection confidence threshold (0.0 to 1.0)
CONFIDENCE_THRESHOLD = 0.5

# Use GPU if available
USE_GPU = True

# =============================================================================
# THREAT DETECTION SETTINGS
# =============================================================================

# Objects considered as threats
THREAT_OBJECTS = [
    'knife',
    'gun', 
    'fight',
    'snatching',
    'weapon',
    'pistol',
    'rifle',
    'assault'
]

# Alert cooldown in seconds (prevents spam alerts)
ALERT_COOLDOWN = 30

# =============================================================================
# SMS ALERT SETTINGS
# =============================================================================

# Twilio SMS configuration (set via environment variables)
# IMPORTANT: Never commit actual credentials to version control!
SMS_ENABLED = os.getenv('SMS_ENABLED', 'true').lower() == 'true'
TWILIO_ACCOUNT_SID = os.getenv('TWILIO_ACCOUNT_SID', '')
TWILIO_AUTH_TOKEN = os.getenv('TWILIO_AUTH_TOKEN', '')
TWILIO_PHONE_NUMBER = os.getenv('TWILIO_PHONE_NUMBER', '')
TARGET_PHONE_NUMBER = os.getenv('TARGET_PHONE_NUMBER', '')

# =============================================================================
# AUDIO ALERT SETTINGS
# =============================================================================

# Audio alert configuration
AUDIO_ALERTS_ENABLED = True

# Audio alert cooldown in seconds (independent from main alert cooldown)
AUDIO_ALERT_COOLDOWN = 5

# Custom audio messages for different threats
AUDIO_ALERT_MESSAGES = {
    'knife': 'SECURITY ALERT. Knife detected',
    'gun': 'SECURITY ALERT. Gun detected', 
    'weapon': 'SECURITY ALERT. Weapon detected',
    'pistol': 'SECURITY ALERT. Pistol detected',
    'rifle': 'SECURITY ALERT. Rifle detected',
    'fight': 'SECURITY ALERT. Fight detected',
    'snatching': 'SECURITY ALERT. Snatching detected',
    'assault': 'SECURITY ALERT. Assault detected'
}

# =============================================================================
# WEB INTERFACE SETTINGS
# =============================================================================

# Server settings
HOST = "0.0.0.0"
PORT = 8000

# CORS settings (for production, restrict to your frontend domain)
CORS_ORIGINS = ["*"]  # Change to specific domains in production

# WebSocket settings
WEBSOCKET_UPDATE_INTERVAL = 1.0  # seconds

# =============================================================================
# LOGGING SETTINGS
# =============================================================================

# Log file path
LOG_FILE = "surveillance.log"

# Maximum log entries to keep in memory
MAX_LOG_ENTRIES = 100

# Log level (DEBUG, INFO, WARNING, ERROR)
LOG_LEVEL = "INFO"

# =============================================================================
# UI SETTINGS
# =============================================================================

# GUI window size
GUI_WIDTH = 1400
GUI_HEIGHT = 900

# Video display settings
VIDEO_DISPLAY_WIDTH = 640
VIDEO_DISPLAY_HEIGHT = 480

# UI update frequency (FPS)
UI_UPDATE_FPS = 10

# =============================================================================
# PERFORMANCE SETTINGS
# =============================================================================

# Video processing FPS
VIDEO_PROCESSING_FPS = 30

# Thread pool size for processing
THREAD_POOL_SIZE = 4

# Memory management
MAX_FRAME_BUFFER = 10

# =============================================================================
# SECURITY SETTINGS
# =============================================================================

# Enable authentication (for production)
AUTH_ENABLED = False

# API key for external access
API_KEY = None

# Rate limiting
RATE_LIMIT_REQUESTS = 100  # requests per minute
RATE_LIMIT_WINDOW = 60     # seconds

# =============================================================================
# CUSTOMIZATION
# =============================================================================

# Custom alert messages
ALERT_MESSAGES = {
    'knife': '⚠️ Knife detected! Potential threat identified.',
    'gun': '🚨 Firearm detected! Immediate attention required!',
    'fight': '⚔️ Physical altercation detected!',
    'snatching': '👜 Theft/snatching incident detected!',
    'weapon': '🔫 Weapon detected! Security alert!'
}

# Custom colors for different threat levels
THREAT_COLORS = {
    'low': (0, 255, 0),      # Green
    'medium': (0, 255, 255),  # Yellow
    'high': (0, 0, 255)       # Red
}

# =============================================================================
# ENVIRONMENT VARIABLES
# =============================================================================

def load_from_env():
    """Load configuration from environment variables"""
    global CAMERA_SOURCE, CONFIDENCE_THRESHOLD, SMS_ENABLED
    
    # Camera settings
    if os.getenv('CAMERA_SOURCE'):
        CAMERA_SOURCE = int(os.getenv('CAMERA_SOURCE'))
    
    # Model settings
    if os.getenv('CONFIDENCE_THRESHOLD'):
        CONFIDENCE_THRESHOLD = float(os.getenv('CONFIDENCE_THRESHOLD'))
    
    # SMS settings
    if os.getenv('SMS_ENABLED'):
        SMS_ENABLED = os.getenv('SMS_ENABLED').lower() == 'true'

# Load environment variables on import
load_from_env()

# =============================================================================
# VALIDATION
# =============================================================================

def validate_config():
    """Validate configuration settings"""
    errors = []
    
    # Validate confidence threshold
    if not 0.0 <= CONFIDENCE_THRESHOLD <= 1.0:
        errors.append("CONFIDENCE_THRESHOLD must be between 0.0 and 1.0")
    
    # Validate camera settings
    if CAMERA_WIDTH <= 0 or CAMERA_HEIGHT <= 0:
        errors.append("Camera dimensions must be positive")
    
    # Validate alert cooldown
    if ALERT_COOLDOWN < 0:
        errors.append("ALERT_COOLDOWN must be non-negative")
    
    if errors:
        raise ValueError("Configuration errors:\n" + "\n".join(errors))

# Validate configuration on import
try:
    validate_config()
except ValueError as e:
    print(f"Configuration Error: {e}")
    # Use default values for critical settings
    CONFIDENCE_THRESHOLD = 0.5
    CAMERA_WIDTH = 640
    CAMERA_HEIGHT = 480
    ALERT_COOLDOWN = 30 

def get_working_camera_source(max_index=3):
    """
    Try to open the configured camera source, then fall back to 0, 1, 2, ...
    Returns the first working camera index, or None if none found.
    """
    try_indices = [CAMERA_SOURCE] + [i for i in range(max_index) if i != CAMERA_SOURCE]
    for idx in try_indices:
        cap = cv2.VideoCapture(idx)
        if cap.isOpened():
            cap.release()
            return idx
        cap.release()
    return None 