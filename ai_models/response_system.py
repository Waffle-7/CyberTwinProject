import subprocess
import os
import json
import logging
from datetime import datetime
from typing import Optional

# إعداد السجلات

logging.basicConfig(
    filename='cybertwin_response.log',
    level=logging.INFO,
    format='%(asctime)s | %(levelname)s | %(message)s'
)

class RealResponseSystem:
    """
    نظام استجابة حقيقي مع تحكم فعلي بالشبكة
    يتطلب صلاحيات root
    """
    
    def __init__(self):
        self.blocked_ips = set()
        self.blocked_ports = set()
        self.isolated_interfaces = set()
        
        # التحقق من صلاحيات root
        if os.geteuid() != 0:
            logging.warning("⚠️ Not running as root - some actions will fail")
            print("⚠️ Warning: Run with sudo for full functionality")

    # 1. حظر IP باستخدام iptables

    def block_ip(self, ip: str, duration_minutes: Optional[int] = None) -> bool:
        """حظر IP محدد"""
        try:
            # إضافة قاعدة حظر
            cmd = ["/usr/sbin/iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"]
            subprocess.run(cmd, check=True, capture_output=True)
            
            self.blocked_ips.add(ip)
            logging.info(f"BLOCKED IP: {ip}")
            print(f"🚫 BLOCKED: {ip}")
            
            # حظر مؤقت (اختياري)
            if duration_minutes:
                self._schedule_unblock(ip, duration_minutes)
            
            return True
            
        except subprocess.CalledProcessError as e:
            logging.error(f"Failed to block {ip}: {e}")
            return False
    
    def unblock_ip(self, ip: str) -> bool:
        """إلغاء حظر IP"""
        try:
            cmd = ["/usr/sbin/iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"]
            subprocess.run(cmd, check=True, capture_output=True)
            
            self.blocked_ips.discard(ip)
            logging.info(f"UNBLOCKED IP: {ip}")
            return True
            
        except subprocess.CalledProcessError:
            return False

    # 2. حظر Port

    def block_port(self, port: int, protocol: str = "tcp") -> bool:
        """حظر منفذ محدد"""
        try:
            cmd = [
                "/usr/sbin/iptables", "-A", "INPUT",
                "-p", protocol,
                "--dport", str(port),
                "-j", "DROP"
            ]
            subprocess.run(cmd, check=True, capture_output=True)
            
            self.blocked_ports.add((port, protocol))
            logging.info(f"BLOCKED PORT: {port}/{protocol}")
            print(f"🔒 BLOCKED PORT: {port}/{protocol}")
            return True
            
        except subprocess.CalledProcessError as e:
            logging.error(f"Failed to block port {port}: {e}")
            return False

    # 3. Rate Limiting (ضد DDoS)

    def apply_rate_limit(self, ip: str, limit: str = "10/minute") -> bool:
        """تحديد معدل الطلبات من IP"""
        try:
            # حذف قاعدة قديمة إن وجدت
            subprocess.run(
                ["/usr/sbin/iptables", "-D", "INPUT", "-s", ip, "-j", "ACCEPT"],
                capture_output=True
            )
            
            # إضافة rate limit
            cmd = [
                "/usr/sbin/iptables", "-A", "INPUT",
                "-s", ip,
                "-m", "limit",
                "--limit", limit,
                "-j", "ACCEPT"
            ]
            subprocess.run(cmd, check=True, capture_output=True)
            
            # حظر ما يتجاوز الحد
            cmd_drop = ["/usr/sbin/iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"]
            subprocess.run(cmd_drop, check=True, capture_output=True)
            
            logging.info(f"RATE LIMITED: {ip} to {limit}")
            print(f"⏱️ RATE LIMITED: {ip} ({limit})")
            return True
            
        except subprocess.CalledProcessError as e:
            logging.error(f"Rate limit failed for {ip}: {e}")
            return False

    # 4. عزل Interface كامل

    def isolate_interface(self, interface: str) -> bool:
        """إيقاف interface شبكة"""
        try:
            cmd = ["ip", "link", "set", interface, "down"]
            subprocess.run(cmd, check=True, capture_output=True)
            
            self.isolated_interfaces.add(interface)
            logging.critical(f"ISOLATED INTERFACE: {interface}")
            print(f"🔌 ISOLATED: {interface}")
            return True
            
        except subprocess.CalledProcessError as e:
            logging.error(f"Failed to isolate {interface}: {e}")
            return False
    
    def restore_interface(self, interface: str) -> bool:
        """إعادة تشغيل interface"""
        try:
            cmd = ["ip", "link", "set", interface, "up"]
            subprocess.run(cmd, check=True, capture_output=True)
            
            self.isolated_interfaces.discard(interface)
            logging.info(f"RESTORED INTERFACE: {interface}")
            return True
            
        except subprocess.CalledProcessError:
            return False

    # 5. إيقاف خدمة

    def stop_service(self, service: str) -> bool:
        """إيقاف خدمة systemd"""
        try:
            cmd = ["systemctl", "stop", service]
            subprocess.run(cmd, check=True, capture_output=True)
            
            logging.warning(f"STOPPED SERVICE: {service}")
            print(f"⏹️ STOPPED: {service}")
            return True
            
        except subprocess.CalledProcessError as e:
            logging.error(f"Failed to stop {service}: {e}")
            return False

    # 6. قتل Process

    def kill_process(self, pid: int = None, name: str = None) -> bool:
        """إنهاء process بالقوة"""
        try:
            if pid:
                cmd = ["kill", "-9", str(pid)]
            elif name:
                cmd = ["pkill", "-9", name]
            else:
                return False
            
            subprocess.run(cmd, check=True, capture_output=True)
            logging.warning(f"KILLED PROCESS: {pid or name}")
            print(f"💀 KILLED: {pid or name}")
            return True
            
        except subprocess.CalledProcessError:
            return False

    # 7. الاستجابة التلقائية حسب الهجوم

    def auto_respond(self, attack_type: str, source_ip: str, **kwargs):
        """استجابة تلقائية بناءً على نوع الهجوم"""
        normalized_attack = (attack_type or "").strip().lower()

        responses = {
            # DDoS - حظر فوري + rate limit
            "DDoS": lambda: (
                self.block_ip(source_ip),
                self.apply_rate_limit("0.0.0.0/0", "100/second")
            ),
            
            # DoS variants
            "DoS Hulk": lambda: self.block_ip(source_ip),
            "DoS GoldenEye": lambda: self.block_ip(source_ip),
            "DoS Slowhttptest": lambda: self.apply_rate_limit(source_ip, "5/minute"),
            "DoS slowloris": lambda: self.apply_rate_limit(source_ip, "2/minute"),
            
            # Brute Force - حظر المنفذ + IP
            "SSH-Patator": lambda: (
                self.block_ip(source_ip),
                self.block_port(22, "tcp")
            ),
            "FTP-Patator": lambda: (
                self.block_ip(source_ip),
                self.block_port(21, "tcp")
            ),
            
            # Bot - عزل كامل
            "Bot": lambda: self.block_ip(source_ip),
            
            # Port Scan - rate limit
            "PortScan": lambda: self.apply_rate_limit(source_ip, "1/second"),
            
            # Infiltration - عزل الشبكة
            "Infiltration": lambda: (
                self.block_ip(source_ip),
                self.stop_service("ssh")
            ),
            
            # Web Attacks
            "Web Attack - Brute Force": lambda: self.block_ip(source_ip),
            "Web Attack - XSS": lambda: self.block_ip(source_ip),
            "Web Attack - SQL Injection": lambda: self.block_ip(source_ip),
            
            # Heartbleed - إيقاف الخدمة فوراً
            "Heartbleed": lambda: (
                self.block_port(443, "tcp"),
                self.stop_service("nginx"),
                self.stop_service("apache2")
            ),

            # Simulator attack types (environment-compatible)
            "dos": lambda: (
                self.block_ip(source_ip),
                self.apply_rate_limit(source_ip, "30/second")
            ),
            "spoofing": lambda: (
                self.block_ip(source_ip),
                self.block_port(1883, "tcp")
            ),
            "unauthorized_access": lambda: (
                self.block_ip(source_ip),
                self.apply_rate_limit(source_ip, "10/minute")
            ),
            "eavesdropping": lambda: (
                self.apply_rate_limit(source_ip, "3/minute"),
                self.block_port(23, "tcp")
            ),
            "firmware_exploit": lambda: (
                self.block_ip(source_ip),
                self.block_port(23, "tcp"),
                self.block_port(8080, "tcp")
            ),
        }

        action = responses.get(attack_type) or responses.get(normalized_attack)
        if action:
            action()
            self._log_forensic(attack_type, source_ip)
        else:
            # استجابة افتراضية
            self.block_ip(source_ip)
            logging.warning(f"Unknown attack type: {attack_type}")

    # 8. تسجيل جنائي

    def _log_forensic(self, attack: str, ip: str):
        """تسجيل للتحليل الجنائي"""
        record = {
            "timestamp": datetime.now().isoformat(),
            "attack_type": attack,
            "source_ip": ip,
            "action_taken": "AUTO_RESPONSE",
            "blocked_ips": list(self.blocked_ips),
            "blocked_ports": list(self.blocked_ports)
        }
        
        with open("forensic_evidence.jsonl", "a") as f:
            f.write(json.dumps(record) + "\n")

    # 9. تنظيف القواعد

    def reset_all_rules(self):
        """مسح جميع قواعد iptables (احترس!)"""
        try:
            subprocess.run(["/usr/sbin/iptables", "-F"], check=True)
            subprocess.run(["/usr/sbin/iptables", "-X"], check=True)
            self.blocked_ips.clear()
            self.blocked_ports.clear()
            logging.info("ALL RULES CLEARED")
            print("🔄 All firewall rules cleared")
        except subprocess.CalledProcessError as e:
            logging.error(f"Reset failed: {e}")
    
    def _schedule_unblock(self, ip: str, minutes: int):
        """جدولة إلغاء الحظر"""
        import threading
        timer = threading.Timer(minutes * 60, self.unblock_ip, args=[ip])
        timer.start()
        print(f"⏰ {ip} will be unblocked in {minutes} minutes")
