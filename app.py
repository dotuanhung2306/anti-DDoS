"""
Web Server chính (Flask) tích hợp hệ thống phát hiện và chống DDoS.
Luồng xử lý: Client -> Web Server -> IP Filter -> Rate Limiter & DDoS Detector -> Endpoint -> Dashboard & Logging.
"""
import hashlib
import logging
import os
import time
from logging.handlers import RotatingFileHandler

from flask import Flask, g, jsonify, redirect, request, url_for

import config
from dashboard.routes import dashboard_bp
from database.database import DatabaseManager
from detector.ddos_detector import DDoSDetector
from detector.rate_limiter import RateLimiter
from detector.traffic_monitor import TrafficMonitor
from security.ip_filter import IPFilter


class SystemContext:
    """Chứa toàn bộ các thành phần lõi của hệ thống chống DDoS."""

    def __init__(self):
        self.protection_enabled: bool = config.PROTECTION_ENABLED
        self.db = DatabaseManager(config.DB_PATH)
        self.monitor = TrafficMonitor(
            window_seconds=config.MONITOR_WINDOW_SECONDS,
            history_seconds=config.HISTORY_SECONDS,
        )
        self.rate_limiter = RateLimiter(
            max_requests=config.RATE_LIMIT_MAX_REQUESTS,
            window_seconds=config.RATE_LIMIT_WINDOW_SECONDS,
        )
        self.ip_filter = IPFilter(
            database=self.db,
            whitelist_ips=config.WHITELIST_IPS,
        )
        self.detector = DDoSDetector(
            traffic_monitor=self.monitor,
            ip_filter=self.ip_filter,
            database=self.db,
            ip_rps_threshold=config.DETECTOR_IP_RPS_THRESHOLD,
            global_rps_threshold=config.DETECTOR_GLOBAL_RPS_THRESHOLD,
            spike_multiplier=config.DETECTOR_SPIKE_MULTIPLIER,
            min_baseline_samples=config.DETECTOR_MIN_BASELINE_SAMPLES,
            violations_to_ban=config.DETECTOR_VIOLATIONS_TO_BAN,
            ban_duration_seconds=config.BAN_DURATION_SECONDS,
        )

    def reset_all(self) -> None:
        self.monitor.reset()
        self.rate_limiter.reset()
        self.detector.reset()
        self.ip_filter.clear_all()
        self.db.clear_all_data()


def setup_logging() -> logging.Logger:
    os.makedirs(config.LOG_DIR, exist_ok=True)
    logger = logging.getLogger("anti_ddos")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        handler = RotatingFileHandler(
            config.LOG_FILE,
            maxBytes=5 * 1024 * 1024,
            backupCount=3,
            encoding="utf-8",
        )
        formatter = logging.Formatter(
            "%(asctime)s | %(levelname)-8s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    return logger


def get_client_ip() -> str:
    """Lấy địa chỉ IP nguồn (hỗ trợ header giả lập trong môi trường lab)."""
    if config.TRUST_SIMULATED_IP_HEADER:
        sim_ip = request.headers.get(config.SIMULATED_IP_HEADER)
        if sim_ip:
            return sim_ip.strip()
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "127.0.0.1"


def is_internal_route(path: str) -> bool:
    """Bỏ qua các route quản trị Dashboard để tránh tự chặn quản trị viên."""
    return (
        path.startswith("/dashboard")
        or path.startswith("/api/dashboard")
        or path.startswith("/static")
        or path == "/favicon.ico"
    )


def create_app() -> Flask:
    app = Flask(
        __name__,
        template_folder=os.path.join(config.BASE_DIR, "dashboard", "templates"),
    )
    # Tắt log mặc định quá dày của Werkzeug khi bị burst traffic
    logging.getLogger("werkzeug").setLevel(logging.ERROR)

    logger = setup_logging()
    system = SystemContext()
    app.config["SYSTEM"] = system
    app.config["LOGGER"] = logger

    app.register_blueprint(dashboard_bp)

    @app.before_request
    def ddos_protection_middleware():
        if is_internal_route(request.path):
            g.track_request = False
            return None

        g.track_request = True
        g.start_time = time.perf_counter()
        g.client_ip = get_client_ip()
        g.action = "ALLOWED"
        g.rate_headers = {}

        if not system.protection_enabled:
            return None

        ip = g.client_ip

        # Bước 1: Kiểm tra IP Filter (Blacklist)
        blocked, reason = system.ip_filter.is_blocked(ip)
        if blocked:
            g.action = "BLOCKED"
            logger.warning("BLOCKED | IP=%s | Path=%s | Reason=%s", ip, request.path, reason)
            return (
                jsonify(
                    {
                        "status": "blocked",
                        "error": "Truy cập bị từ chối bởi hệ thống chống DDoS.",
                        "reason": reason,
                        "ip": ip,
                    }
                ),
                403,
            )

        # Bước 2: Kiểm tra Rate Limiter
        allowed, remaining, retry_after = system.rate_limiter.check(ip)
        if not allowed:
            should_block, ban_reason = system.detector.inspect(ip, rate_limited=True)
            if should_block:
                g.action = "BLOCKED"
                logger.warning(
                    "AUTO-BANNED | IP=%s | Path=%s | Reason=%s", ip, request.path, ban_reason
                )
                return (
                    jsonify(
                        {
                            "status": "blocked",
                            "error": "IP của bạn đã bị chặn do gửi request vượt ngưỡng liên tục.",
                            "reason": ban_reason,
                            "ip": ip,
                        }
                    ),
                    403,
                )

            g.action = "RATE_LIMITED"
            g.rate_headers = {
                "X-RateLimit-Limit": str(config.RATE_LIMIT_MAX_REQUESTS),
                "X-RateLimit-Remaining": "0",
                "Retry-After": str(retry_after),
            }
            logger.info(
                "RATE_LIMITED | IP=%s | Path=%s | RetryAfter=%.2fs", ip, request.path, retry_after
            )
            return (
                jsonify(
                    {
                        "status": "rate_limited",
                        "error": "Quá nhiều yêu cầu (429 Too Many Requests). Vui lòng thử lại sau.",
                        "retry_after": retry_after,
                        "ip": ip,
                    }
                ),
                429,
            )

        # Bước 3: Phân tích lưu lượng bằng DDoS Detector
        should_block, ban_reason = system.detector.inspect(ip, rate_limited=False)
        if should_block:
            g.action = "BLOCKED"
            logger.warning(
                "AUTO-BANNED | IP=%s | Path=%s | Reason=%s", ip, request.path, ban_reason
            )
            return (
                jsonify(
                    {
                        "status": "blocked",
                        "error": "Phát hiện lưu lượng tấn công DDoS. IP đã bị chặn.",
                        "reason": ban_reason,
                        "ip": ip,
                    }
                ),
                403,
            )

        g.rate_headers = {
            "X-RateLimit-Limit": str(config.RATE_LIMIT_MAX_REQUESTS),
            "X-RateLimit-Remaining": str(remaining),
        }
        return None

    @app.after_request
    def record_traffic_after_request(response):
        if getattr(g, "track_request", False):
            latency_ms = round((time.perf_counter() - g.start_time) * 1000.0, 2)
            ip = getattr(g, "client_ip", "unknown")
            action = getattr(g, "action", "ALLOWED")

            for k, v in getattr(g, "rate_headers", {}).items():
                response.headers[k] = v

            system.monitor.record_request(ip=ip, action=action, latency_ms=latency_ms)
            system.db.log_request(
                ip=ip,
                method=request.method,
                path=request.path,
                status_code=response.status_code,
                latency_ms=latency_ms,
                action=action,
            )
        return response

    # === Các Endpoint nghiệp vụ mục tiêu (Target Endpoints) ===

    @app.route("/")
    def index():
        return jsonify(
            {
                "service": "Hệ thống Web Server có bảo vệ chống DDoS",
                "status": "ok",
                "protection_enabled": system.protection_enabled,
                "dashboard_url": url_for("dashboard.dashboard_page"),
            }
        )

    @app.route("/api/data")
    def api_data():
        """Endpoint mô phỏng tác vụ xử lý nghiệp vụ nhẹ trên server."""
        # Mô phỏng một phép tính mật mã nhẹ (SHA-256 lặp) để thấy tác động tài nguyên khi bị flood
        digest = b"anti-ddos-lab-payload"
        for _ in range(300):
            digest = hashlib.sha256(digest).digest()
        return jsonify(
            {
                "status": "ok",
                "message": "Dữ liệu trả về thành công",
                "checksum": digest.hex()[:16],
                "server_time": time.time(),
            }
        )

    @app.route("/api/health")
    def api_health():
        return jsonify({"status": "healthy", "timestamp": time.time()})

    @app.route("/admin")
    def admin_redirect():
        return redirect(url_for("dashboard.dashboard_page"))

    return app


app = create_app()

if __name__ == "__main__":
    print(f"[*] Hệ thống chống DDoS đang chạy tại http://{config.HOST}:{config.PORT}")
    print(f"[*] Dashboard giám sát: http://{config.HOST}:{config.PORT}/dashboard")
    app.run(host=config.HOST, port=config.PORT, debug=config.DEBUG, threaded=True)
