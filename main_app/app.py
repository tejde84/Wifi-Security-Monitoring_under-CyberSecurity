from flask import Flask, render_template, request, jsonify, redirect, url_for, session, flash
import threading
import time
import json
import subprocess
import re
import platform
from datetime import datetime
import psutil
import socket
import netifaces
from collections import defaultdict, deque
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash
import os

app = Flask(__name__)
app.secret_key = 'your_secret_key_here'  # Change this in production

# Database setup
def init_db():
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.commit()
    conn.close()

init_db()

# Global variables for real-time monitoring
connected_devices = []
attack_detections = []
network_stats = {
    'total_devices': 0,
    'upload_speed': 0,
    'download_speed': 0,
    'signal_strength': 0,
    'total_attacks': 0,
    'active_attacks': 0,
    'passive_attacks': 0
}

# Real-time data queues for live updates
traffic_data = deque(maxlen=50)
attack_data = deque(maxlen=20)

class RealTimeWiFiMonitor:
    def __init__(self):
        self.is_monitoring = False
        self.monitor_thread = None
        self.previous_bytes_sent = 0
        self.previous_bytes_recv = 0
        self.last_update = time.time()
        self.network_range = self._get_network_range()
        self.known_devices = set()
        self.suspicious_activities = []
        
    def _get_network_range(self):
        """Get the local network range"""
        try:
            # Get local IP
            local_ip = self._get_local_ip()
            if local_ip:
                # Get network prefix (assuming /24 subnet)
                network_prefix = '.'.join(local_ip.split('.')[:3])
                return f"{network_prefix}.0/24"
        except:
            pass
        return "192.168.1.0/24"  # Fallback
    
    def start_monitoring(self):
        """Start real-time monitoring"""
        if not self.is_monitoring:
            self.is_monitoring = True
            self.monitor_thread = threading.Thread(target=self._real_time_monitor)
            self.monitor_thread.daemon = True
            self.monitor_thread.start()
            return True
        return False
    
    def stop_monitoring(self):
        """Stop monitoring"""
        self.is_monitoring = False
        if self.monitor_thread:
            self.monitor_thread.join(timeout=2)
        return True
    
    def _real_time_monitor(self):
        """Real-time monitoring loop"""
        last_scan = 0
        last_traffic_check = 0
        
        while self.is_monitoring:
            current_time = time.time()
            
            try:
                # Scan for devices every 5 seconds
                if current_time - last_scan >= 5:
                    self._real_time_scan_devices()
                    last_scan = current_time
                
                # Check traffic every 2 seconds
                if current_time - last_traffic_check >= 2:
                    self._update_real_traffic_stats()
                    self._detect_attacks_real_time()
                    last_traffic_check = current_time
                
                time.sleep(0.5)  # Small sleep to prevent CPU overload
                
            except Exception as e:
                print(f"Real-time monitor error: {e}")
                time.sleep(5)
    
    def _real_time_scan_devices(self):
        """Real-time device scanning using multiple methods"""
        global connected_devices
        
        devices = []
        
        try:
            # Method 1: ARP table scanning (most reliable)
            devices.extend(self._arp_scan_improved())
            
            # Method 2: Active connections
            devices.extend(self._get_active_connections())
            
            # Method 3: Network interface detection
            devices.extend(self._get_network_interfaces())
            
            # Remove duplicates and update
            unique_devices = {}
            for device in devices:
                key = device['ip'] + device['mac']
                if key not in unique_devices:
                    unique_devices[key] = device
                else:
                    # Update existing device with new info
                    unique_devices[key].update(device)
            
            # Convert back to list
            devices = list(unique_devices.values())
            
            # Detect new devices and potential attacks
            self._detect_new_devices(devices)
            
            # Update global variable
            connected_devices = devices
            network_stats['total_devices'] = len(devices)
            
        except Exception as e:
            print(f"Real-time scan error: {e}")
    
    def _arp_scan_improved(self):
        """Improved ARP scanning that works on all systems"""
        devices = []
        
        try:
            # Try system ARP table first (works on all platforms)
            devices.extend(self._system_arp_scan())
            
            # Try advanced ARP scanning if available
            try:
                # Only import scapy if available and on supported platform
                import scapy.all as scapy
                from scapy.layers.l2 import ARP, Ether
                
                # Use L3 socket to avoid layer 2 issues
                devices.extend(self._scapy_arp_scan())
            except ImportError:
                print("Scapy not available, using system ARP only")
            except Exception as e:
                print(f"Scapy ARP scan failed: {e}")
                
        except Exception as e:
            print(f"ARP scan failed: {e}")
            
        return devices
    
    def _scapy_arp_scan(self):
        """Scapy-based ARP scan using L3 socket"""
        devices = []
        
        try:
            import scapy.all as scapy
            from scapy.layers.l2 import ARP
            
            # Create ARP request using L3 socket
            arp_request = ARP(pdst=self.network_range)
            
            # Use L3 socket to avoid layer 2 issues
            answered_list = scapy.sr(arp_request, timeout=2, verbose=False)[0]
            
            for sent, received in answered_list:
                device_info = {
                    'ip': received.psrc,
                    'mac': received.hwsrc.upper(),
                    'hostname': self._resolve_hostname(received.psrc),
                    'vendor': self._get_mac_vendor(received.hwsrc),
                    'status': 'Active',
                    'last_seen': datetime.now().strftime("%H:%M:%S"),
                    'type': self._guess_device_type(received.hwsrc)
                }
                devices.append(device_info)
                
        except Exception as e:
            print(f"Scapy L3 ARP scan failed: {e}")
            
        return devices
    
    def _system_arp_scan(self):
        """System ARP table scan - works on all platforms"""
        devices = []
        
        try:
            if platform.system() == "Windows":
                result = subprocess.run(['arp', '-a'], capture_output=True, text=True, timeout=5)
                for line in result.stdout.split('\n'):
                    if 'dynamic' in line.lower() or 'static' in line.lower():
                        # Match IP and MAC addresses in various formats
                        ip_mac_pattern = r'(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})'
                        matches = re.findall(ip_mac_pattern, line)
                        for ip, mac in matches:
                            if self._is_local_ip(ip):
                                devices.append({
                                    'ip': ip,
                                    'mac': mac.upper(),
                                    'hostname': self._resolve_hostname(ip),
                                    'vendor': self._get_mac_vendor(mac),
                                    'status': 'Active',
                                    'last_seen': datetime.now().strftime("%H:%M:%S"),
                                    'type': self._guess_device_type(mac)
                                })
            else:  # Linux and macOS
                result = subprocess.run(['arp', '-a'], capture_output=True, text=True, timeout=5)
                for line in result.stdout.split('\n'):
                    # Match patterns like (192.168.1.1) at aa:bb:cc:dd:ee:ff
                    ip_mac_pattern = r'\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]{17})'
                    matches = re.findall(ip_mac_pattern, line)
                    for ip, mac in matches:
                        if self._is_local_ip(ip):
                            devices.append({
                                'ip': ip,
                                'mac': mac.upper(),
                                'hostname': self._resolve_hostname(ip),
                                'vendor': self._get_mac_vendor(mac),
                                'status': 'Active',
                                'last_seen': datetime.now().strftime("%H:%M:%S"),
                                'type': self._guess_device_type(mac)
                            })
                            
                    # Also try alternative pattern for some systems
                    alt_pattern = r'(\d+\.\d+\.\d+\.\d+)\s+ether\s+([0-9a-fA-F:]{17})'
                    alt_matches = re.findall(alt_pattern, line)
                    for ip, mac in alt_matches:
                        if self._is_local_ip(ip):
                            devices.append({
                                'ip': ip,
                                'mac': mac.upper(),
                                'hostname': self._resolve_hostname(ip),
                                'vendor': self._get_mac_vendor(mac),
                                'status': 'Active',
                                'last_seen': datetime.now().strftime("%H:%M:%S"),
                                'type': self._guess_device_type(mac)
                            })
        except Exception as e:
            print(f"System ARP scan failed: {e}")
            
        return devices
    
    def _get_active_connections(self):
        """Get active network connections"""
        devices = []
        
        try:
            connections = psutil.net_connections()
            local_ips = set()
            
            for conn in connections:
                if conn.laddr:
                    if hasattr(conn.laddr, 'ip'):
                        ip = conn.laddr.ip
                    else:
                        ip = conn.laddr[0]
                    
                    if self._is_local_ip(ip) and ip not in local_ips:
                        local_ips.add(ip)
                        devices.append({
                            'ip': ip,
                            'mac': self._get_mac_from_ip(ip),
                            'hostname': self._resolve_hostname(ip),
                            'vendor': 'Active Connection',
                            'status': 'Connected',
                            'last_seen': datetime.now().strftime("%H:%M:%S"),
                            'type': 'Network Device'
                        })
        except Exception as e:
            print(f"Active connections scan failed: {e}")
            
        return devices
    
    def _get_network_interfaces(self):
        """Get network interface information"""
        devices = []
        
        try:
            for interface in netifaces.interfaces():
                addrs = netifaces.ifaddresses(interface)
                
                # Get IPv4 addresses
                if netifaces.AF_INET in addrs:
                    for addr_info in addrs[netifaces.AF_INET]:
                        ip = addr_info['addr']
                        if self._is_local_ip(ip) and ip != '127.0.0.1':
                            # Get MAC address
                            mac = 'Unknown'
                            if netifaces.AF_LINK in addrs:
                                mac = addrs[netifaces.AF_LINK][0]['addr']
                            
                            devices.append({
                                'ip': ip,
                                'mac': mac.upper(),
                                'hostname': self._resolve_hostname(ip),
                                'vendor': self._get_mac_vendor(mac),
                                'status': 'Interface',
                                'last_seen': datetime.now().strftime("%H:%M:%S"),
                                'type': 'Network Interface'
                            })
        except Exception as e:
            print(f"Network interfaces scan failed: {e}")
            
        return devices
    
    def _detect_new_devices(self, current_devices):
        """Detect new devices on network"""
        current_macs = {device['mac'] for device in current_devices if device['mac'] != 'Unknown'}
        new_macs = current_macs - self.known_devices
        
        if new_macs and self.known_devices:  # Don't alert on initial scan
            for mac in new_macs:
                device = next((d for d in current_devices if d['mac'] == mac), None)
                if device:
                    self._log_attack(
                        "Passive", 
                        "New Device Detected", 
                        f"New device {device['hostname']} ({device['mac']}) joined network",
                        "Low",
                        device['ip']
                    )
        
        self.known_devices = current_macs
    
    def _update_real_traffic_stats(self):
        """Update real-time traffic statistics"""
        global network_stats
        
        try:
            current_time = time.time()
            time_delta = current_time - self.last_update
            
            net_io = psutil.net_io_counters()
            current_sent = net_io.bytes_sent
            current_recv = net_io.bytes_recv
            
            # Calculate real speeds
            if self.previous_bytes_sent > 0 and time_delta > 0:
                upload_speed = (current_sent - self.previous_bytes_sent) / time_delta / 1024
                download_speed = (current_recv - self.previous_bytes_recv) / time_delta / 1024
                
                network_stats['upload_speed'] = round(upload_speed, 2)
                network_stats['download_speed'] = round(download_speed, 2)
                
                # Add to traffic data for charts
                traffic_data.append({
                    'timestamp': datetime.now().strftime("%H:%M:%S"),
                    'upload': upload_speed,
                    'download': download_speed
                })
            
            self.previous_bytes_sent = current_sent
            self.previous_bytes_recv = current_recv
            self.last_update = current_time
            
            # Update signal strength based on network activity
            self._update_signal_strength()
            
        except Exception as e:
            print(f"Traffic stats error: {e}")
    
    def _update_signal_strength(self):
        """Calculate pseudo signal strength based on network metrics"""
        try:
            # Base signal strength with some variation
            base_strength = 75
            
            # Add variation based on time and activity
            import math
            time_variation = math.sin(time.time() * 0.5) * 10
            activity_variation = min(20, network_stats['upload_speed'] + network_stats['download_speed']) / 2
            
            signal_strength = base_strength + time_variation + activity_variation
            network_stats['signal_strength'] = max(10, min(100, signal_strength))
            
        except Exception as e:
            print(f"Signal strength error: {e}")
            network_stats['signal_strength'] = 75
    
    def _detect_attacks_real_time(self):
        """Real-time attack detection"""
        try:
            # Check for unusual traffic patterns
            if len(traffic_data) > 5:
                recent_upload = sum([d['upload'] for d in list(traffic_data)[-3:]]) / 3
                recent_download = sum([d['download'] for d in list(traffic_data)[-3:]]) / 3
                
                # Alert on high traffic
                if recent_upload > 500 or recent_download > 1000:
                    self._log_attack(
                        "Active",
                        "High Network Traffic",
                        f"Unusual traffic: Upload: {recent_upload:.1f}KB/s, Download: {recent_download:.1f}KB/s",
                        "Medium",
                        "Network"
                    )
            
            # Check for too many devices (possible network scan)
            if len(connected_devices) > 15:
                self._log_attack(
                    "Passive",
                    "Network Reconnaissance",
                    f"Unusual number of devices detected: {len(connected_devices)}",
                    "Low",
                    "Multiple"
                )
                
            # Check for rapid device changes
            if len(self.known_devices) > 5:
                device_changes = len([d for d in connected_devices if d['mac'] not in self.known_devices])
                if device_changes > 3:
                    self._log_attack(
                        "Active",
                        "Rapid Device Changes",
                        f"Detected {device_changes} new devices in short time",
                        "Medium",
                        "Network"
                    )
                    
        except Exception as e:
            print(f"Attack detection error: {e}")
    
    def _log_attack(self, category, attack_type, description, severity, source_ip):
        """Log detected attack"""
        global attack_detections
        
        attack_info = {
            'id': len(attack_detections) + 1,
            'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            'category': category,
            'type': attack_type,
            'description': description,
            'severity': severity,
            'source_ip': source_ip
        }
        
        attack_detections.append(attack_info)
        attack_data.append(attack_info)
        
        # Update stats
        network_stats['total_attacks'] += 1
        if category == "Active":
            network_stats['active_attacks'] += 1
        else:
            network_stats['passive_attacks'] += 1
        
        # Keep only recent detections
        if len(attack_detections) > 50:
            attack_detections.pop(0)
    
    # Helper methods
    def _get_local_ip(self):
        """Get local IP address"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            return local_ip
        except:
            try:
                return socket.gethostbyname(socket.gethostname())
            except:
                return "127.0.0.1"
    
    def _is_local_ip(self, ip):
        """Check if IP is in local network range"""
        try:
            if ip.startswith('192.168.') or ip.startswith('10.') or (ip.startswith('172.') and 16 <= int(ip.split('.')[1]) <= 31):
                return True
            return False
        except:
            return False
    
    def _resolve_hostname(self, ip):
        """Resolve hostname from IP address"""
        try:
            return socket.gethostbyaddr(ip)[0]
        except:
            # Try to get device name from ARP table
            try:
                if platform.system() == "Windows":
                    result = subprocess.run(['arp', '-a', ip], capture_output=True, text=True, timeout=2)
                    if "dynamic" in result.stdout.lower():
                        return f"Device-{ip.split('.')[-1]}"
                else:
                    result = subprocess.run(['arp', ip], capture_output=True, text=True, timeout=2)
                    if "ether" in result.stdout.lower():
                        return f"Device-{ip.split('.')[-1]}"
            except:
                pass
            return f"Unknown-{ip.split('.')[-1]}"
    
    def _get_mac_from_ip(self, ip):
        """Get MAC address from IP using ARP table"""
        try:
            if platform.system() == "Windows":
                result = subprocess.run(['arp', '-a', ip], capture_output=True, text=True, timeout=3)
                matches = re.findall(r'([0-9a-fA-F-]{17})', result.stdout)
                return matches[0].upper() if matches else "Unknown"
            else:
                result = subprocess.run(['arp', ip], capture_output=True, text=True, timeout=3)
                matches = re.findall(r'([0-9a-fA-F:]{17})', result.stdout)
                return matches[0].upper() if matches else "Unknown"
        except:
            return "Unknown"
    
    def _get_mac_vendor(self, mac):
        """Get vendor from MAC address"""
        vendor_db = {
            '001C42': 'Cisco', '001D60': 'Cisco', '0021D1': 'Cisco',
            '001C43': 'Cisco', '001D61': 'Cisco', '0021D2': 'Cisco',
            '000C29': 'VMware', '000C30': 'VMware', '005056': 'VMware',
            '000569': 'Microsoft', '00155D': 'Microsoft', '001DD8': 'Microsoft',
            '001D92': 'Dell', '00219B': 'Dell', '00248C': 'Dell',
            '0016CB': 'Apple', '001E52': 'Apple', '001EC2': 'Apple',
            '001A2B': 'Samsung', '001E7D': 'Samsung', '002427': 'Samsung',
            '001F3A': 'Google', '0021D1': 'Google', '00236C': 'Google',
            '080027': 'VirtualBox', '0A0027': 'VirtualBox'
        }
        
        try:
            if mac == "Unknown":
                return "Unknown Vendor"
            
            # Clean MAC address
            clean_mac = mac.replace(':', '').replace('-', '').upper()[:6]
            
            # Check vendor database
            for prefix, vendor in vendor_db.items():
                if clean_mac.startswith(prefix):
                    return vendor
            
            # Common patterns
            if clean_mac.startswith('000C29') or clean_mac.startswith('005056'):
                return "VMware"
            elif clean_mac.startswith('080027') or clean_mac.startswith('0A0027'):
                return "VirtualBox"
            elif clean_mac.startswith('00155D') or clean_mac.startswith('000569'):
                return "Microsoft"
            elif clean_mac.startswith('0016CB') or clean_mac.startswith('001E52'):
                return "Apple"
            elif clean_mac.startswith('001A2B') or clean_mac.startswith('001E7D'):
                return "Samsung"
            else:
                return "Unknown Vendor"
                
        except:
            return "Unknown Vendor"
    
    def _guess_device_type(self, mac):
        """Guess device type based on MAC vendor"""
        vendor = self._get_mac_vendor(mac).lower()
        
        if 'apple' in vendor: return 'Apple Device'
        elif 'samsung' in vendor: return 'Samsung Device'
        elif 'microsoft' in vendor: return 'Windows Device'
        elif 'dell' in vendor: return 'Computer'
        elif 'cisco' in vendor: return 'Networking'
        elif 'vmware' in vendor or 'virtual' in vendor: return 'Virtual Machine'
        elif 'google' in vendor: return 'Google Device'
        else: return 'Network Device'

# Initialize monitor
wifi_monitor = RealTimeWiFiMonitor()

# Authentication routes
@app.route('/')
def landing():
    """Landing page"""
    if 'user_id' in session:
        return redirect(url_for('index'))
    return render_template('landing.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    """User registration"""
    if 'user_id' in session:
        return redirect(url_for('index'))
    
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']
        confirm_password = request.form['confirm_password']
        
        # Validation
        if not username or not email or not password:
            flash('All fields are required!', 'danger')
            return render_template('register.html')
        
        if password != confirm_password:
            flash('Passwords do not match!', 'danger')
            return render_template('register.html')
        
        if len(password) < 6:
            flash('Password must be at least 6 characters long!', 'danger')
            return render_template('register.html')
        
        # Hash password
        hashed_password = generate_password_hash(password)
        
        # Save to database
        try:
            conn = sqlite3.connect('users.db')
            c = conn.cursor()
            c.execute('INSERT INTO users (username, email, password) VALUES (?, ?, ?)',
                     (username, email, hashed_password))
            conn.commit()
            conn.close()
            
            flash('Registration successful! Please login.', 'success')
            return redirect(url_for('login'))
            
        except sqlite3.IntegrityError:
            flash('Username or email already exists!', 'danger')
        except Exception as e:
            flash('Registration failed! Please try again.', 'danger')
    
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    """User login"""
    if 'user_id' in session:
        return redirect(url_for('index'))
    
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        # Validate credentials
        conn = sqlite3.connect('users.db')
        c = conn.cursor()
        c.execute('SELECT * FROM users WHERE username = ? OR email = ?', (username, username))
        user = c.fetchone()
        conn.close()
        
        if user and check_password_hash(user[3], password):
            session['user_id'] = user[0]
            session['username'] = user[1]
            flash('Login successful!', 'success')
            return redirect(url_for('index'))
        else:
            flash('Invalid username/email or password!', 'danger')
    
    return render_template('login.html')

@app.route('/logout')
def logout():
    """User logout"""
    session.clear()
    flash('You have been logged out!', 'info')
    return redirect(url_for('landing'))

@app.route('/dashboard')
def index():
    """Main dashboard - requires login"""
    if 'user_id' not in session:
        flash('Please login to access the dashboard!', 'warning')
        return redirect(url_for('login'))
    return render_template('index.html', username=session['username'])

# Monitoring routes (protected)
@app.route('/start_monitoring', methods=['POST'])
def start_monitoring():
    if 'user_id' not in session:
        return jsonify({'status': 'error', 'message': 'Authentication required'}), 401
    try:
        success = wifi_monitor.start_monitoring()
        return jsonify({
            'status': 'success' if success else 'already_running',
            'message': 'Real-time monitoring started' if success else 'Already running'
        })
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)})

@app.route('/stop_monitoring', methods=['POST'])
def stop_monitoring():
    if 'user_id' not in session:
        return jsonify({'status': 'error', 'message': 'Authentication required'}), 401
    try:
        success = wifi_monitor.stop_monitoring()
        return jsonify({
            'status': 'success' if success else 'error',
            'message': 'Monitoring stopped'
        })
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)})

@app.route('/get_realtime_data')
def get_realtime_data():
    if 'user_id' not in session:
        return jsonify({'status': 'error', 'message': 'Authentication required'}), 401
    return jsonify({
        'devices': connected_devices,
        'stats': network_stats,
        'attacks': list(attack_data),
        'traffic': list(traffic_data),
        'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    })

@app.route('/scan_now', methods=['POST'])
def scan_now():
    if 'user_id' not in session:
        return jsonify({'status': 'error', 'message': 'Authentication required'}), 401
    try:
        wifi_monitor._real_time_scan_devices()
        return jsonify({
            'status': 'success',
            'message': 'Network scan completed',
            'devices_found': len(connected_devices)
        })
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)})

@app.route('/clear_attacks', methods=['POST'])
def clear_attacks():
    if 'user_id' not in session:
        return jsonify({'status': 'error', 'message': 'Authentication required'}), 401
    global attack_detections, attack_data
    attack_detections.clear()
    attack_data.clear()
    network_stats.update({'total_attacks': 0, 'active_attacks': 0, 'passive_attacks': 0})
    return jsonify({'status': 'success', 'message': 'Attack history cleared'})

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)