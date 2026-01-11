from ultralytics import YOLO
import cv2
import time
from utils.sms_alert import send_threat_alert
from audio_alert import play_voice_alert
import torch
import config
import sys
import logging
import json
from datetime import datetime
from collections import defaultdict

# Configure logging to suppress verbose outputs for a cleaner terminal
logging.getLogger('twilio.http_client').setLevel(logging.WARNING)
logging.getLogger('comtypes.client._code_cache').setLevel(logging.WARNING)
logging.getLogger('comtypes').setLevel(logging.WARNING)
logging.getLogger('audio_alert').setLevel(logging.WARNING)

class DetectionStatsManager:
    """Manages detection statistics for the monitoring dashboard"""
    
    def __init__(self, stats_file="detection_stats.json"):
        self.stats_file = stats_file
        self.object_counts = defaultdict(int)
        self.total_detections = 0
        self.recent_detections = []
        self.session_start = datetime.now()
        
    def add_detection(self, object_name, confidence, is_threat=False):
        """Add a new detection to statistics"""
        self.object_counts[object_name] += 1
        self.total_detections += 1
        
        detection_data = {
            'object': object_name,
            'confidence': confidence * 100,  # Convert to percentage
            'is_threat': is_threat,
            'timestamp': datetime.now().isoformat()
        }
        
        self.recent_detections.append(detection_data)
        # Keep only last 100 detections
        if len(self.recent_detections) > 100:
            self.recent_detections = self.recent_detections[-100:]
    
    def save_stats(self, fps=0):
        """Save statistics to file for monitor to read"""
        try:
            stats_data = {
                'total_detections': self.total_detections,
                'object_counts': dict(self.object_counts),
                'recent_detections': self.recent_detections,
                'fps': fps,
                'session_start': self.session_start.isoformat(),
                'last_update': datetime.now().isoformat()
            }
            
            with open(self.stats_file, 'w') as f:
                json.dump(stats_data, f, indent=2)
        except Exception as e:
            pass  # Silently handle file write errors

def main():
    """Main detection stream function"""
    print("🛡️ IntelliGuardAI - Command Line Surveillance")
    print("=" * 50)

    # Initialize statistics manager
    stats_manager = DetectionStatsManager()

    try:
        # Load YOLO model
        print(f"📦 Loading YOLO model: {config.MODEL_PATH}")
        model = YOLO(config.MODEL_PATH)
        print("✅ Model loaded successfully")

        # Initialize camera
        camera_index = config.get_working_camera_source()
        if camera_index is None:
            print("❌ No available camera found! Please check your webcam connection.")
            return
        print(f"📹 Initializing camera (source: {camera_index})")
        cap = cv2.VideoCapture(0)  # 0 for webcam
        if not cap.isOpened():
            print(f"❌ Error: Could not open camera source: {camera_index}")
            return

        # Set camera properties
        cap.set(cv2.CAP_PROP_FRAME_WIDTH, config.CAMERA_WIDTH)
        cap.set(cv2.CAP_PROP_FRAME_HEIGHT, config.CAMERA_HEIGHT)
        cap.set(cv2.CAP_PROP_FPS, config.CAMERA_FPS)
        print(f"✅ Camera initialized: {config.CAMERA_WIDTH}x{config.CAMERA_HEIGHT} @ {config.CAMERA_FPS}fps")

        # Check CUDA availability
        cuda_available = torch.cuda.is_available()
        print(f"🔧 CUDA Available: {cuda_available}")
        device = 'cuda' if cuda_available and config.USE_GPU else 'cpu'
        print(f"🎯 Using device: {device}")

        # Initialize alert system
        alert_cooldown = config.ALERT_COOLDOWN
        last_alert_time = {}
        last_audio_alert_time = {}

        print(f"⚠️ Threat objects: {', '.join(config.THREAT_OBJECTS)}")
        print(f"⏱️ Alert cooldown: {alert_cooldown} seconds")
        print("🚀 Starting detection... Press 'q' to quit")
        print("=" * 50)

        frame_count = 0
        start_time = time.time()
        last_frame_time = time.time()
        current_fps = 0.0
        fps_history = []

        while True:
            ret, frame = cap.read()
            if not ret:
                print("❌ Error: Could not read frame from camera")
                break

            frame_count += 1

            # Calculate real-time FPS
            current_time = time.time()
            frame_time = 0
            if last_frame_time > 0:
                frame_time = current_time - last_frame_time
                current_fps = 1.0 / frame_time if frame_time > 0 else 0.0
                fps_history.append(current_fps)
                if len(fps_history) > 30:
                    fps_history.pop(0)
            last_frame_time = current_time

            # Process frame for detections
            try:
                results = model.predict(
                    source=frame,
                    conf=config.CONFIDENCE_THRESHOLD,
                    verbose=False,
                    device=device,
                )
            except Exception as e:
                print(f"❌ Error processing frame: {e}")
                continue

            threats_detected = []
            for r in results:
                boxes = r.boxes
                for box in boxes:
                    cls_id = int(box.cls[0])
                    label = model.names[cls_id]
                    confidence = float(box.conf[0])

                    # Coordinates
                    x1, y1, x2, y2 = map(int, box.xyxy[0])

                    # Color based on threat level
                    if label in config.THREAT_OBJECTS:
                        color = (0, 0, 255)
                        threats_detected.append((label, confidence))
                    else:
                        color = (0, 255, 0)

                    # Draw rectangle and label
                    cv2.rectangle(frame, (x1, y1), (x2, y2), color, 2)
                    cv2.putText(
                        frame,
                        f"{label} {confidence:.2f}",
                        (x1, y1 - 10),
                        cv2.FONT_HERSHEY_SIMPLEX,
                        0.6,
                        color,
                        2,
                    )

                    print(f"👁️ Detected: {label} (confidence: {confidence:.2f})")

                    # Record detection in statistics
                    is_threat = label in config.THREAT_OBJECTS
                    stats_manager.add_detection(label, confidence, is_threat)

            # Handle threat alerts
            for threat_type, confidence in threats_detected:
                current_time = time.time()
                last_time = last_alert_time.get(threat_type, 0)

                if current_time - last_time > alert_cooldown:
                    print(f"🚨 THREAT ALERT: {threat_type} detected!")

                    # Send SMS alert
                    if send_threat_alert(threat_type, confidence):
                        print("[✅] SMS alert sent successfully")
                    else:
                        print("[❌] SMS alert failed")

                    last_alert_time[threat_type] = current_time
                else:
                    remaining = alert_cooldown - (current_time - last_time)
                    print(f"[⏳] Cooldown active for {threat_type}, {remaining:.1f}s remaining")

                # Handle audio alerts (separate cooldown)
                if config.AUDIO_ALERTS_ENABLED:
                    last_audio_time = last_audio_alert_time.get(threat_type, 0)
                    if current_time - last_audio_time > config.AUDIO_ALERT_COOLDOWN:
                        try:
                            _ = config.AUDIO_ALERT_MESSAGES.get(
                                threat_type, f"SECURITY ALERT. {threat_type} detected"
                            )
                            play_voice_alert(threat_type, "CLI Camera")
                            print("[🔊] Audio alert triggered")
                            last_audio_alert_time[threat_type] = current_time
                        except Exception as e:
                            print(f"[❌] Audio alert failed: {e}")
                    else:
                        audio_remaining = (
                            config.AUDIO_ALERT_COOLDOWN - (current_time - last_audio_time)
                        )
                        print(
                            f"[🔇] Audio cooldown active, {audio_remaining:.1f}s remaining"
                        )

            # Overlays
            avg_fps = sum(fps_history) / len(fps_history) if fps_history else current_fps
            frame_time_ms = frame_time * 1000
            cv2.putText(
                frame,
                f"FPS: {avg_fps:.1f}",
                (10, 30),
                cv2.FONT_HERSHEY_SIMPLEX,
                0.7,
                (0, 255, 255),
                2,
            )
            cv2.putText(
                frame,
                f"Frame Time: {frame_time_ms:.1f}ms",
                (10, 60),
                cv2.FONT_HERSHEY_SIMPLEX,
                0.5,
                (0, 255, 255),
                1,
            )
            cv2.putText(
                frame,
                f"Frame: {frame_count}",
                (10, 85),
                cv2.FONT_HERSHEY_SIMPLEX,
                0.5,
                (0, 255, 255),
                1,
            )

            cv2.imshow("IntelliGuardAI - Live Surveillance", frame)
            if cv2.waitKey(1) & 0xFF == ord('q'):
                print("\n🛑 Quit command received")
                break

            if frame_count % 30 == 0:
                elapsed_total = time.time() - start_time
                overall_fps = frame_count / elapsed_total if elapsed_total > 0 else 0
                print(
                    f"📊 Real-time FPS: {avg_fps:.1f} | Overall FPS: {overall_fps:.1f} | Frame: {frame_count} | Frame Time: {frame_time_ms:.1f}ms"
                )
                stats_manager.save_stats(avg_fps)

    except KeyboardInterrupt:
        print("\n🛑 Interrupted by user")
    except Exception as e:
        print(f"❌ Unexpected error: {e}")
    finally:
        print("🧹 Cleaning up...")
        if 'cap' in locals():
            cap.release()
        cv2.destroyAllWindows()
        print("✅ Cleanup complete")

if __name__ == "__main__":
    main()
