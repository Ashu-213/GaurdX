from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import StreamingResponse, FileResponse
from pydantic import BaseModel
from fastapi.middleware.cors import CORSMiddleware
from ultralytics import YOLO
import base64
import numpy as np
import cv2
import json
import asyncio
from datetime import datetime
import threading
import time
from typing import List, Dict
import io
import logging

app = FastAPI()

# Background task for periodic statistics broadcasting
statistics_task = None

async def periodic_statistics_broadcast():
    """Background task to broadcast statistics periodically"""
    while True:
        try:
            await asyncio.sleep(2)  # Broadcast every 2 seconds
            await broadcast_statistics()
        except Exception as e:
            logger.error(f"Error in periodic statistics broadcast: {e}")

@app.on_event("startup")
async def startup_event():
    """Start background tasks"""
    global statistics_task
    statistics_task = asyncio.create_task(periodic_statistics_broadcast())

# Import configuration and audio alerts
import config
from audio_alert import play_voice_alert

# Configure logging
logging.basicConfig(
    level=getattr(logging, config.LOG_LEVEL),
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Enable CORS for all origins (adjust in production)
app.add_middleware(
    CORSMiddleware,
    allow_origins=config.CORS_ORIGINS,  # Use configured CORS settings
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Load YOLO model once at startup
try:
    model = YOLO(config.MODEL_PATH)  # Use configured model path
    logger.info(f"YOLO model loaded successfully: {config.MODEL_PATH}")
except Exception as e:
    logger.error(f"Failed to load YOLO model: {e}")
    raise

# Global variables for real-time updates
connected_clients: List[WebSocket] = []
detection_logs: List[Dict] = []
current_threats: List[str] = []

# Statistics tracking
object_counts: Dict[str, int] = {}
detection_count = 0
fps_history = []
confidence_history = []
current_fps = 0.0
last_frame_time = time.time()

# Alert cooldown tracking (separate for SMS and audio)
last_sms_alert_time = {}
last_audio_alert_time = {}
last_frame = None
frame_lock = threading.Lock()
camera_lock = threading.Lock()

# Use configured threat objects
THREAT_OBJECTS = config.THREAT_OBJECTS

class ImageInput(BaseModel):
    image_data: str  # base64-encoded image string

class ThreatAlert(BaseModel):
    threat_type: str
    timestamp: str
    confidence: float
    location: str = "Unknown"

@app.get("/")
def read_root():
    """
    Health check endpoint.
    """
    return {
        "message": "IntelliGuardAI Surveillance API Running!", 
        "status": "active",
        "version": "1.0.0",
        "timestamp": datetime.now().isoformat()
    }

@app.get("/web")
def serve_web():
    return FileResponse("static/index.html")

@app.get("/api/status")
def get_status():
    """
    Get current system status and recent detections.
    """
    # Calculate average confidence
    avg_confidence = sum(confidence_history) / len(confidence_history) if confidence_history else 0.0
    
    return {
        "status": "active",
        "current_threats": current_threats,
        "recent_detections": detection_logs[-10:] if detection_logs else [],
        "connected_clients": len(connected_clients),
        "total_detections": len(detection_logs),
        "statistics": {
            "object_counts": object_counts,
            "detection_count": detection_count,
            "avg_confidence": avg_confidence,
            "fps": current_fps
        },
        "timestamp": datetime.now().isoformat()
    }

@app.get("/api/threats")
def get_threats():
    """
    Get current active threats.
    """
    return {"threats": current_threats, "timestamp": datetime.now().isoformat()}

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    connected_clients.append(websocket)
    logger.info(f"WebSocket client connected. Total clients: {len(connected_clients)}")
    
    # Send initial statistics when client connects
    try:
        await broadcast_statistics()
    except Exception as e:
        logger.error(f"Error sending initial statistics: {e}")
    
    try:
        while True:
            # Send periodic updates
            await asyncio.sleep(config.WEBSOCKET_UPDATE_INTERVAL)
            await websocket.send_text(json.dumps({
                "type": "status",
                "current_threats": current_threats,
                "recent_detections": detection_logs[-5:] if detection_logs else [],
                "timestamp": datetime.now().isoformat()
            }))
            
            # Send statistics update periodically
            await broadcast_statistics()
            
    except WebSocketDisconnect:
        connected_clients.remove(websocket)
        logger.info(f"WebSocket client disconnected. Total clients: {len(connected_clients)}")
    except Exception as e:
        logger.error(f"WebSocket error: {e}")
        if websocket in connected_clients:
            connected_clients.remove(websocket)

async def broadcast_detection(detection_data: Dict):
    """
    Broadcast detection updates to all connected clients.
    """
    if not connected_clients:
        return
        
    message = json.dumps({
        "type": "detection",
        "data": detection_data
    })
    
    # Create a copy of the list to avoid modification during iteration
    clients_to_remove = []
    
    for client in connected_clients:
        try:
            await client.send_text(message)
        except Exception as e:
            logger.error(f"Error sending detection to client: {e}")
            clients_to_remove.append(client)
    
    # Remove failed clients
    for client in clients_to_remove:
        if client in connected_clients:
            connected_clients.remove(client)

async def broadcast_statistics():
    """
    Broadcast statistics updates to all connected clients.
    """
    if not connected_clients:
        return
    
    # Calculate average confidence
    avg_confidence = sum(confidence_history) / len(confidence_history) if confidence_history else 0.0
    
    message = json.dumps({
        "type": "statistics",
        "data": {
            "object_counts": object_counts,
            "detection_count": detection_count,
            "avg_confidence": avg_confidence,
            "fps": current_fps,
            "timestamp": datetime.now().isoformat()
        }
    })
    
    # Create a copy of the list to avoid modification during iteration
    clients_to_remove = []
    
    for client in connected_clients:
        try:
            await client.send_text(message)
        except Exception as e:
            logger.error(f"Error sending statistics to client: {e}")
            clients_to_remove.append(client)
    
    # Remove failed clients
    for client in clients_to_remove:
        if client in connected_clients:
            connected_clients.remove(client)

def process_frame(frame):
    """
    Process a frame and return detection results.
    """
    try:
        results = model.predict(source=frame, conf=config.CONFIDENCE_THRESHOLD, verbose=False)
        detected_objects = []
        threats = []
        
        for r in results:
            boxes = r.boxes
            for box in boxes:
                cls_id = int(box.cls[0])
                label = model.names[cls_id]
                confidence = float(box.conf[0])
                
                detected_objects.append({
                    "label": label,
                    "confidence": confidence,
                    "bbox": box.xyxy[0].tolist()
                })
                
                if label in THREAT_OBJECTS:
                    threats.append({
                        "type": label,
                        "confidence": confidence,
                        "timestamp": datetime.now().isoformat()
                    })
        
        return detected_objects, threats
        
    except Exception as e:
        logger.error(f"Error processing frame: {e}")
        return [], []

def handle_audio_alerts(threats: List[Dict]):
    """
    Handle audio alerts for detected threats with cooldown management.
    
    Args:
        threats: List of threat dictionaries with type, confidence, timestamp
    """
    if not config.AUDIO_ALERTS_ENABLED:
        return
        
    global last_audio_alert_time
    current_time = time.time()
    
    for threat in threats:
        threat_type = threat["type"]
        confidence = threat["confidence"]
        
        # Check audio alert cooldown
        last_time = last_audio_alert_time.get(threat_type, 0)
        if current_time - last_time > config.AUDIO_ALERT_COOLDOWN:
            # Get custom message or use default
            custom_message = config.AUDIO_ALERT_MESSAGES.get(
                threat_type, 
                f"SECURITY ALERT. {threat_type} detected"
            )
            
            # Determine location (could be enhanced with camera zones later)
            location = "Web Camera"
            
            # Play audio alert
            try:
                play_voice_alert(threat_type, location)
                logger.info(f"🔊 Audio alert triggered: {threat_type}")
                last_audio_alert_time[threat_type] = current_time
            except Exception as e:
                logger.error(f"Audio alert failed: {e}")
        else:
            remaining = config.AUDIO_ALERT_COOLDOWN - (current_time - last_time)
            logger.debug(f"Audio alert cooldown active for {threat_type}, {remaining:.1f}s remaining")

@app.post("/analyze")
def analyze_image(input: ImageInput):
    """
    Endpoint to analyze an image for threats.
    """
    # Decode base64 image
    try:
        img_bytes = base64.b64decode(input.image_data)
        nparr = np.frombuffer(img_bytes, np.uint8)
        frame = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
        
        if frame is None:
            return {"error": "Invalid image data: Could not decode image"}
            
    except Exception as e:
        logger.error(f"Image decoding error: {e}")
        return {"error": f"Invalid image data: {e}"}

    # Process frame
    detected_objects, threats = process_frame(frame)
    
    # Update statistics
    global object_counts, detection_count, confidence_history, current_fps, last_frame_time
    
    # Update object counts
    for obj in detected_objects:
        label = obj["label"]
        object_counts[label] = object_counts.get(label, 0) + 1
        detection_count += 1
        
        # Track confidence for statistics
        confidence_history.append(obj["confidence"])
        if len(confidence_history) > 100:  # Keep last 100 confidence values
            confidence_history.pop(0)
    
    # Calculate FPS
    current_time = time.time()
    if last_frame_time > 0:
        frame_time = current_time - last_frame_time
        current_fps = 1.0 / frame_time if frame_time > 0 else 0.0
    last_frame_time = current_time
    
    # Handle audio alerts for detected threats
    if threats:
        handle_audio_alerts(threats)
    
    # Update global state
    global current_threats, detection_logs
    current_threats = [t["type"] for t in threats]
    
    detection_log = {
        "timestamp": datetime.now().isoformat(),
        "objects": [obj["label"] for obj in detected_objects],
        "threats": threats,
        "frame_processed": True
    }
    detection_logs.append(detection_log)
    
    # Keep only last configured number of logs
    if len(detection_logs) > config.MAX_LOG_ENTRIES:
        detection_logs = detection_logs[-config.MAX_LOG_ENTRIES:]
    
    # Broadcast to WebSocket clients
    asyncio.create_task(broadcast_detection(detection_log))
    asyncio.create_task(broadcast_statistics())
    asyncio.create_task(broadcast_detection(detection_log))

    return {
        "detected_objects": detected_objects,
        "threats": threats,
        "threat_detected": bool(threats),
        "timestamp": datetime.now().isoformat()
    }

def generate_frames():
    """
    Generate video frames for streaming.
    """
    cap = None
    max_failed_frames = 20
    failed_frames = 0
    camera_index = config.get_working_camera_source()
    if camera_index is None:
        logger.error("No available camera found! Sending error frame.")
        # Yield a red error frame
        error_frame = (np.zeros((config.CAMERA_HEIGHT, config.CAMERA_WIDTH, 3), dtype=np.uint8))
        error_frame[:] = (0, 0, 255)  # Red
        cv2.putText(error_frame, "Camera Not Found!", (50, config.CAMERA_HEIGHT // 2), cv2.FONT_HERSHEY_SIMPLEX, 1.2, (255,255,255), 3)
        ret, buffer = cv2.imencode('.jpg', error_frame, [cv2.IMWRITE_JPEG_QUALITY, 80])
        if ret:
            for _ in range(100):
                yield (b'--frame\r\nContent-Type: image/jpeg\r\n\r\n' + buffer.tobytes() + b'\r\n')
                time.sleep(0.1)
        return
    try:
        cap = cv2.VideoCapture(camera_index)
        cap.set(cv2.CAP_PROP_FRAME_WIDTH, config.CAMERA_WIDTH)
        cap.set(cv2.CAP_PROP_FRAME_HEIGHT, config.CAMERA_HEIGHT)
        cap.set(cv2.CAP_PROP_FPS, config.CAMERA_FPS)
        logger.info(f"Video stream started on camera index {camera_index}")
        while True:
            ret, frame = cap.read()
            if not ret or frame is None or frame.size == 0 or (frame == 0).all():
                failed_frames += 1
                logger.warning(f"Could not read frame from camera (fail count: {failed_frames})")
                if failed_frames >= max_failed_frames:
                    logger.error("Too many failed frames. Stopping video stream.")
                    break
                # Yield a blank frame to keep the stream alive
                blank = (255 * np.ones((config.CAMERA_HEIGHT, config.CAMERA_WIDTH, 3), dtype=np.uint8))
                ret, buffer = cv2.imencode('.jpg', blank, [cv2.IMWRITE_JPEG_QUALITY, 80])
                if ret:
                    yield (b'--frame\r\nContent-Type: image/jpeg\r\n\r\n' + buffer.tobytes() + b'\r\n')
                time.sleep(0.1)
                continue
            failed_frames = 0
            # Process frame for detections
            detected_objects, threats = process_frame(frame)
            
            # Draw detections on frame
            for obj in detected_objects:
                bbox = obj["bbox"]
                x1, y1, x2, y2 = map(int, bbox)
                label = obj["label"]
                confidence = obj["confidence"]
                
                # Color based on threat level
                color = (0, 0, 255) if label in THREAT_OBJECTS else (0, 255, 0)
                
                cv2.rectangle(frame, (x1, y1), (x2, y2), color, 2)
                cv2.putText(
                    frame,
                    f"{label} {confidence:.2f}",
                    (x1, y1 - 10),
                    cv2.FONT_HERSHEY_SIMPLEX,
                    0.6,
                    color,
                    2
                )
            
            # Update global state and statistics
            global current_threats, detection_logs, last_frame, object_counts, detection_count, confidence_history, current_fps, last_frame_time
            
            # Update statistics for detected objects
            for obj in detected_objects:
                label = obj["label"]
                object_counts[label] = object_counts.get(label, 0) + 1
                detection_count += 1
                
                # Track confidence for statistics
                confidence_history.append(obj["confidence"])
                if len(confidence_history) > 100:  # Keep last 100 confidence values
                    confidence_history.pop(0)
            
            # Calculate FPS
            current_time = time.time()
            if last_frame_time > 0:
                frame_time = current_time - last_frame_time
                current_fps = 1.0 / frame_time if frame_time > 0 else 0.0
            last_frame_time = current_time
            
            with frame_lock:
                last_frame = frame.copy()
                current_threats = [t["type"] for t in threats]
                
                if detected_objects:
                    detection_log = {
                        "timestamp": datetime.now().isoformat(),
                        "objects": [obj["label"] for obj in detected_objects],
                        "threats": threats,
                        "frame_processed": True
                    }
                    detection_logs.append(detection_log)
                    
                    # Keep only last configured number of logs
                    if len(detection_logs) > config.MAX_LOG_ENTRIES:
                        detection_logs = detection_logs[-config.MAX_LOG_ENTRIES:]
            
            # Encode frame for streaming
            ret, buffer = cv2.imencode('.jpg', frame, [cv2.IMWRITE_JPEG_QUALITY, 80])
            if not ret:
                continue
                
            frame_bytes = buffer.tobytes()
            yield (b'--frame\r\nContent-Type: image/jpeg\r\n\r\n' + frame_bytes + b'\r\n')
                   
    except Exception as e:
        logger.error(f"Error in video stream: {e}")
    finally:
        if cap:
            cap.release()
            logger.info("Video stream stopped")

@app.get("/video_feed")
def video_feed():
    """
    Stream video feed with real-time detection overlays.
    """
    return StreamingResponse(
        generate_frames(),
        media_type="multipart/x-mixed-replace; boundary=frame"
    )

@app.get("/api/logs")
def get_logs(limit: int = 50):
    """
    Get recent detection logs.
    """
    if limit > config.MAX_LOG_ENTRIES:
        limit = config.MAX_LOG_ENTRIES
    
    return {"logs": detection_logs[-limit:] if detection_logs else []}

@app.get("/api/camera_status")
def camera_status():
    """API endpoint to check camera health."""
    cap = cv2.VideoCapture(config.CAMERA_SOURCE)
    status = cap.isOpened()
    cap.release()
    return {"camera_ok": status}

@app.on_event("shutdown")
async def shutdown_event():
    """
    Cleanup on application shutdown.
    """
    logger.info("Shutting down IntelliGuardAI server...")
    # Cancel background tasks
    if statistics_task:
        statistics_task.cancel()
    # Clear connected clients
    connected_clients.clear()

if __name__ == "__main__":
    import uvicorn
    logger.info(f"Starting IntelliGuardAI server on {config.HOST}:{config.PORT}")
    uvicorn.run(app, host=config.HOST, port=config.PORT)
