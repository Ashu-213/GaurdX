#!/usr/bin/env python3
"""
IntelliGuardAI - Real-time Detection Monitor
==========================================

This module provides a live CLI dashboard showing:
- Detection accuracy statistics
- Object detection counts
- Performance metrics
- Live graphs and charts
- Threat detection analytics

Usage:
    python detection_monitor.py
"""

import time
import json
import threading
from collections import defaultdict, deque
from datetime import datetime, timedelta
import os
import sys
import argparse

# For CLI graphs and charts
try:
    import matplotlib.pyplot as plt
    import matplotlib.animation as animation
    from matplotlib.patches import Rectangle
    import numpy as np
    MATPLOTLIB_AVAILABLE = True
except ImportError:
    MATPLOTLIB_AVAILABLE = False

# For terminal-based charts (fallback)
try:
    import plotext as plt_text
    PLOTEXT_AVAILABLE = True
except ImportError:
    PLOTEXT_AVAILABLE = False

class DetectionMonitor:
    """Real-time detection monitoring and analytics dashboard"""
    
    def __init__(self, stats_file="detection_stats.json", update_interval=1.0):
        self.stats_file = stats_file
        self.update_interval = update_interval
        self.running = False
        
        # Statistics storage
        self.detection_history = deque(maxlen=1000)  # Last 1000 detections
        self.object_counts = defaultdict(int)
        self.confidence_history = deque(maxlen=100)  # Last 100 confidence scores
        self.threat_detections = deque(maxlen=50)    # Last 50 threat detections
        self.fps_history = deque(maxlen=60)          # Last 60 FPS readings
        
        # Performance metrics
        self.total_detections = 0
        self.total_threats = 0
        self.session_start_time = datetime.now()
        self.last_detection_time = None
        
        # Thread for monitoring
        self.monitor_thread = None
        
    def load_stats(self):
        """Load detection statistics from file"""
        try:
            if os.path.exists(self.stats_file):
                with open(self.stats_file, 'r') as f:
                    data = json.load(f)
                    return data
        except Exception as e:
            print(f"⚠️ Could not load stats: {e}")
        return {}
    
    def display_header(self):
        """Display the dashboard header"""
        os.system('cls' if os.name == 'nt' else 'clear')
        print("🛡️" + "="*70 + "🛡️")
        print("   IntelliGuardAI - Live Detection Monitor Dashboard")
        print("🛡️" + "="*70 + "🛡️")
        print()
    
    def display_summary_stats(self):
        """Display summary statistics"""
        runtime = datetime.now() - self.session_start_time
        avg_confidence = np.mean(self.confidence_history) if self.confidence_history else 0
        avg_fps = np.mean(self.fps_history) if self.fps_history else 0
        
        print("📊 SESSION SUMMARY")
        print("-" * 50)
        print(f"🕐 Runtime: {str(runtime).split('.')[0]}")
        print(f"🎯 Total Detections: {self.total_detections}")
        print(f"🚨 Threat Detections: {self.total_threats}")
        print(f"📈 Average Confidence: {avg_confidence:.2f}%")
        print(f"⚡ Average FPS: {avg_fps:.1f}")
        if self.last_detection_time:
            time_since = datetime.now() - self.last_detection_time
            print(f"⏰ Last Detection: {time_since.seconds}s ago")
        print()
    
    def display_object_counts(self):
        """Display object detection counts"""
        print("🎯 OBJECT DETECTION COUNTS")
        print("-" * 50)
        
        if not self.object_counts:
            print("   No detections yet...")
        else:
            # Sort by count (descending)
            sorted_objects = sorted(self.object_counts.items(), key=lambda x: x[1], reverse=True)
            
            for obj_name, count in sorted_objects[:10]:  # Top 10
                # Create a simple bar chart
                bar_length = min(30, int(count * 30 / max(self.object_counts.values())))
                bar = "█" * bar_length + "░" * (30 - bar_length)
                
                # Color coding for threats
                emoji = "🚨" if obj_name in ['knife', 'gun', 'weapon', 'pistol'] else "👁️"
                print(f"  {emoji} {obj_name:<15} │{bar}│ {count:>4}")
        print()
    
    def display_confidence_chart(self):
        """Display confidence score trends (text-based)"""
        print("📈 CONFIDENCE TRENDS (Last 20 detections)")
        print("-" * 50)
        
        if not self.confidence_history:
            print("   No confidence data yet...")
            return
        
        # Get last 20 confidence scores
        recent_conf = list(self.confidence_history)[-20:]
        if not recent_conf:
            return
        
        # Create text-based line chart
        height = 10
        width = len(recent_conf)
        max_conf = max(recent_conf)
        min_conf = min(recent_conf)
        
        if max_conf == min_conf:
            max_conf += 0.1  # Avoid division by zero
        
        # Normalize to chart height
        normalized = [(conf - min_conf) / (max_conf - min_conf) * (height - 1) for conf in recent_conf]
        
        # Print chart
        for y in range(height - 1, -1, -1):
            line = f"{min_conf + (max_conf - min_conf) * y / (height - 1):5.1f} │"
            for x, norm_val in enumerate(normalized):
                if abs(norm_val - y) < 0.5:
                    line += "●"
                elif y == 0:
                    line += "─"
                else:
                    line += " "
            print(line)
        
        # X-axis
        print("      └" + "─" * width)
        print("       " + " " * (width - 8) + "Timeline →")
        print()
    
    def display_threat_alerts(self):
        """Display recent threat detections"""
        print("🚨 RECENT THREAT ALERTS")
        print("-" * 50)
        
        if not self.threat_detections:
            print("   No threats detected (Good news!)")
        else:
            for threat in list(self.threat_detections)[-5:]:  # Last 5 threats
                time_str = threat['timestamp'].strftime("%H:%M:%S")
                print(f"  🚨 {time_str} - {threat['type']} ({threat['confidence']:.1f}%)")
        print()
    
    def display_performance_metrics(self):
        """Display performance metrics"""
        print("⚡ PERFORMANCE METRICS")
        print("-" * 50)
        
        if self.fps_history:
            current_fps = self.fps_history[-1] if self.fps_history else 0
            avg_fps = np.mean(self.fps_history)
            max_fps = max(self.fps_history)
            min_fps = min(self.fps_history)
            
            print(f"  Current FPS: {current_fps:.1f}")
            print(f"  Average FPS: {avg_fps:.1f}")
            print(f"  Max FPS: {max_fps:.1f}")
            print(f"  Min FPS: {min_fps:.1f}")
            
            # FPS trend indicator
            if len(self.fps_history) > 1:
                trend = "↗️" if self.fps_history[-1] > self.fps_history[-2] else "↘️"
                print(f"  Trend: {trend}")
        else:
            print("   No performance data yet...")
        print()
    
    def create_matplotlib_dashboard(self):
        """Create a matplotlib-based real-time dashboard"""
        if not MATPLOTLIB_AVAILABLE:
            print("⚠️ Matplotlib not available. Install with: pip install matplotlib")
            return
        
        fig, ((ax1, ax2), (ax3, ax4)) = plt.subplots(2, 2, figsize=(12, 8))
        fig.suptitle('IntelliGuardAI - Real-time Detection Dashboard', fontsize=16)
        
        def animate(frame):
            # Clear axes
            ax1.clear()
            ax2.clear()
            ax3.clear()
            ax4.clear()
            
            # Object counts bar chart
            if self.object_counts:
                objects = list(self.object_counts.keys())[:10]
                counts = [self.object_counts[obj] for obj in objects]
                bars = ax1.bar(objects, counts)
                ax1.set_title('Object Detection Counts')
                ax1.set_ylabel('Count')
                plt.setp(ax1.get_xticklabels(), rotation=45, ha='right')
                
                # Color threats red
                for i, obj in enumerate(objects):
                    if obj in ['knife', 'gun', 'weapon', 'pistol']:
                        bars[i].set_color('red')
            
            # Confidence trend line
            if self.confidence_history:
                conf_data = list(self.confidence_history)[-50:]
                ax2.plot(conf_data, 'b-', linewidth=2)
                ax2.set_title('Confidence Trend')
                ax2.set_ylabel('Confidence %')
                ax2.set_ylim(0, 100)
                ax2.grid(True, alpha=0.3)
            
            # FPS performance
            if self.fps_history:
                fps_data = list(self.fps_history)[-60:]
                ax3.plot(fps_data, 'g-', linewidth=2)
                ax3.set_title('FPS Performance')
                ax3.set_ylabel('FPS')
                ax3.grid(True, alpha=0.3)
            
            # Threat detection timeline
            if self.threat_detections:
                threat_times = [t['timestamp'] for t in self.threat_detections]
                threat_types = [t['type'] for t in self.threat_detections]
                
                # Convert to relative minutes
                now = datetime.now()
                minutes_ago = [(now - t).total_seconds() / 60 for t in threat_times]
                
                ax4.scatter(minutes_ago, range(len(threat_times)), c='red', s=50)
                ax4.set_title('Threat Detection Timeline')
                ax4.set_xlabel('Minutes Ago')
                ax4.set_ylabel('Detection #')
                ax4.invert_xaxis()
        
        ani = animation.FuncAnimation(fig, animate, interval=2000, cache_frame_data=False)
        plt.tight_layout()
        plt.show()
    
    def update_from_detection_data(self):
        """Update statistics from detection data file"""
        try:
            stats = self.load_stats()
            if not stats:
                return
            
            # Update counters
            if 'total_detections' in stats:
                self.total_detections = stats['total_detections']
            
            if 'object_counts' in stats:
                self.object_counts.update(stats['object_counts'])
            
            if 'recent_detections' in stats:
                for detection in stats['recent_detections']:
                    self.confidence_history.append(detection.get('confidence', 0))
                    if detection.get('is_threat', False):
                        self.total_threats += 1
                        self.threat_detections.append({
                            'type': detection.get('object', 'Unknown'),
                            'confidence': detection.get('confidence', 0),
                            'timestamp': datetime.fromisoformat(detection.get('timestamp', datetime.now().isoformat()))
                        })
            
            if 'fps' in stats:
                self.fps_history.append(stats['fps'])
            
            self.last_detection_time = datetime.now()
            
        except Exception as e:
            pass  # Silently handle file read errors
    
    def run_cli_dashboard(self):
        """Run the CLI-based dashboard"""
        print("🚀 Starting IntelliGuardAI Detection Monitor...")
        print("   Press Ctrl+C to exit")
        time.sleep(2)
        
        self.running = True
        
        try:
            while self.running:
                self.update_from_detection_data()
                self.display_header()
                self.display_summary_stats()
                self.display_object_counts()
                self.display_confidence_chart()
                self.display_threat_alerts()
                self.display_performance_metrics()
                
                print("🔄 Auto-refreshing every {} seconds... (Press Ctrl+C to exit)".format(self.update_interval))
                time.sleep(self.update_interval)
                
        except KeyboardInterrupt:
            print("\n🛑 Dashboard stopped by user")
        except Exception as e:
            print(f"\n❌ Dashboard error: {e}")
        finally:
            self.running = False
    
    def run_graph_dashboard(self):
        """Run the matplotlib-based dashboard"""
        if not MATPLOTLIB_AVAILABLE:
            print("❌ Matplotlib not available. Please install it:")
            print("   pip install matplotlib")
            return
        
        print("🚀 Starting Graphical Dashboard...")
        self.create_matplotlib_dashboard()

def main():
    """Main function"""
    parser = argparse.ArgumentParser(description='IntelliGuardAI Detection Monitor')
    parser.add_argument('--mode', choices=['cli', 'graph'], default='cli', 
                       help='Dashboard mode: cli for terminal, graph for matplotlib')
    parser.add_argument('--interval', type=float, default=1.0,
                       help='Update interval in seconds (default: 1.0)')
    parser.add_argument('--stats-file', default='detection_stats.json',
                       help='Stats file to monitor (default: detection_stats.json)')
    
    args = parser.parse_args()
    
    monitor = DetectionMonitor(stats_file=args.stats_file, update_interval=args.interval)
    
    if args.mode == 'cli':
        monitor.run_cli_dashboard()
    elif args.mode == 'graph':
        monitor.run_graph_dashboard()

if __name__ == "__main__":
    main()
