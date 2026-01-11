"""
Audio Alert System for Threat Detection
=====================================

This module provides audio alert functionality for the AI surveillance system.
It plays voice alerts when threats are detected, providing immediate audio feedback
for security personnel.

Dependencies:
    - pyttsx3: Text-to-speech engine

Usage:
    from audio_alert import play_voice_alert
    play_voice_alert("Knife", "Main Gate")
"""

import pyttsx3
import logging
from typing import Optional
import threading
import time
import queue

# Configure logging
logging.basicConfig(level=logging.WARNING)  # Changed from INFO to WARNING
logger = logging.getLogger(__name__)

class AudioAlertSystem:
    """Audio alert system using text-to-speech for threat notifications."""
    
    def __init__(self):
        """Initialize the audio alert system."""
        self.engine = None
        self.is_initialized = False
        self.last_alert_time = 0
        self.min_alert_interval = 3  # Minimum seconds between alerts to prevent spam
        self.alert_queue = queue.Queue()
        self.worker_thread = None
        self.is_running = False
        self._lock = threading.Lock()
        
    def _initialize_engine(self):
        """Initialize the text-to-speech engine."""
        try:
            self.engine = pyttsx3.init()
            
            # Configure voice properties
            voices = self.engine.getProperty('voices')
            if voices:
                # Try to use a female voice if available, otherwise use default
                for voice in voices:
                    if 'female' in voice.name.lower() or 'zira' in voice.name.lower():
                        self.engine.setProperty('voice', voice.id)
                        break
            
            # Set speech rate (words per minute)
            self.engine.setProperty('rate', 180)
            
            # Set volume (0.0 to 1.0)
            self.engine.setProperty('volume', 0.9)
            
            self.is_initialized = True
            # Removed verbose initialization message for cleaner terminal
            
        except Exception as e:
            logger.error(f"Failed to initialize audio engine: {e}")
            self.is_initialized = False
    
    def _can_play_alert(self) -> bool:
        """Check if enough time has passed since the last alert."""
        current_time = time.time()
        if current_time - self.last_alert_time >= self.min_alert_interval:
            self.last_alert_time = current_time
            return True
        return False
    
    def _start_worker_thread(self):
        """Start the worker thread for processing audio alerts."""
        if self.worker_thread is None or not self.worker_thread.is_alive():
            self.is_running = True
            self.worker_thread = threading.Thread(target=self._audio_worker, daemon=True)
            self.worker_thread.start()
    
    def _audio_worker(self):
        """Worker thread that processes audio alerts from the queue."""
        if not self.is_initialized:
            self._initialize_engine()
        
        while self.is_running:
            try:
                # Wait for a message with timeout
                message = self.alert_queue.get(timeout=1.0)
                if message is None:  # Shutdown signal
                    break
                
                if self.is_initialized and self.engine:
                    # Removed verbose logging for cleaner terminal output
                    try:
                        self.engine.say(message)
                        self.engine.runAndWait()
                    except Exception as e:
                        logger.error(f"Error during speech: {e}")
                        # Reinitialize engine if there's an error
                        try:
                            self.engine.stop()
                            self._initialize_engine()
                        except:
                            pass
                else:
                    logger.warning("Audio engine not available, skipping audio alert")
                
                self.alert_queue.task_done()
                
            except queue.Empty:
                continue
            except Exception as e:
                logger.error(f"Error in audio worker: {e}")
    
    def _queue_alert(self, message: str):
        """Queue an alert message for playback."""
        with self._lock:
            self._start_worker_thread()
            try:
                self.alert_queue.put(message, block=False)
            except queue.Full:
                logger.warning("Alert queue is full, dropping message")
    
    def play_threat_alert(self, threat_type: str, location: str = "CCTV"):
        """
        Play an audio alert for detected threats.
        
        Args:
            threat_type (str): Type of threat detected (e.g., "Knife", "Gun", "Person")
            location (str): Location where threat was detected (default: "CCTV")
        """
        if not self._can_play_alert():
            logger.debug("Alert suppressed due to rate limiting")
            return
        
        try:
            # Normalize threat type for better pronunciation
            threat_display = threat_type.replace('_', ' ').title()
            
            # Create alert message
            if threat_type.lower() in ['knife', 'gun', 'weapon']:
                urgency = "SECURITY ALERT"
                message = f"{urgency}. {threat_display} detected at {location}. Immediate attention required."
            else:
                message = f"Alert. {threat_display} detected at {location}."
            
            # Queue the alert for playback
            self._queue_alert(message)
            
        except Exception as e:
            logger.error(f"Error in play_threat_alert: {e}")
    
    def shutdown(self):
        """Shutdown the audio alert system."""
        self.is_running = False
        if self.worker_thread and self.worker_thread.is_alive():
            self.alert_queue.put(None)  # Shutdown signal
            self.worker_thread.join(timeout=2.0)

# Global instance for easy access
_alert_system = AudioAlertSystem()

def play_voice_alert(threat_type: str, location: str = "CCTV"):
    """
    Play a voice alert for detected threats.
    
    This is the main function to be called from detection code when a threat is identified.
    
    Args:
        threat_type (str): Type of threat detected (e.g., "Knife", "Gun", "Person")
        location (str): Location where threat was detected (default: "CCTV")
    
    Example:
        play_voice_alert("Knife", "Main Gate")
        play_voice_alert("Gun", "Entrance Camera")
        play_voice_alert("Unauthorized Person", "Restricted Area")
    """
    _alert_system.play_threat_alert(threat_type, location)

def set_alert_interval(seconds: int):
    """
    Set the minimum interval between audio alerts to prevent spam.
    
    Args:
        seconds (int): Minimum seconds between alerts
    """
    _alert_system.min_alert_interval = max(1, seconds)
    logger.info(f"Alert interval set to {seconds} seconds")

def test_audio_system():
    """Test the audio alert system."""
    print("Testing audio alert system...")
    
    # Test basic alert
    play_voice_alert("Test Alert", "System Check")
    time.sleep(2)
    
    # Test weapon alert
    play_voice_alert("Knife", "Main Entrance")
    time.sleep(2)
    
    # Test rate limiting
    print("Testing rate limiting (should be suppressed)...")
    play_voice_alert("Test", "Rate Limit Check")
    
    print("Audio system test completed.")

if __name__ == "__main__":
    # Run test when script is executed directly
    test_audio_system()
