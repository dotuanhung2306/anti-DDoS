"""
Cấu hình trung tâm cho hệ thống chống DDoS (môi trường lab).
"""
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# === Cấu hình Web Server ===
HOST = "127.0.0.1"
PORT = 5000
DEBUG = False

# Bật/tắt cơ chế bảo vệ (có thể thay đổi trực tiếp từ Dashboard hoặc API khi chạy thực nghiệm)
PROTECTION_ENABLED = True

# Cho phép đọc IP nguồn giả lập từ header X-Simulated-IP trong môi trường lab
TRUST_SIMULATED_IP_HEADER = True
SIMULATED_IP_HEADER = "X-Simulated-IP"

# === Cấu hình Traffic Monitor ===
MONITOR_WINDOW_SECONDS = 10          # Cửa sổ trượt tính RPS (giây)
HISTORY_SECONDS = 60                 # Số giây lưu lịch sử biểu đồ real-time

# === Cấu hình Rate Limiter (Sliding Window) ===
RATE_LIMIT_MAX_REQUESTS = 10         # Số request tối đa cho mỗi IP trong 1 cửa sổ
RATE_LIMIT_WINDOW_SECONDS = 5        # Độ dài cửa sổ giới hạn tốc độ (giây)

# === Cấu hình DDoS Detector ===
DETECTOR_IP_RPS_THRESHOLD = 4.0      # Ngưỡng RPS trên 1 IP bị xem là tấn công Flood
DETECTOR_GLOBAL_RPS_THRESHOLD = 40.0 # Ngưỡng tổng RPS toàn hệ thống bị xem là cảnh báo/tấn công
DETECTOR_SPIKE_MULTIPLIER = 3.0      # Hệ số đột biến so với mức nền (baseline)
DETECTOR_MIN_BASELINE_SAMPLES = 5    # Số mẫu tối thiểu để tính baseline
DETECTOR_VIOLATIONS_TO_BAN = 3       # Số lần vượt ngưỡng/rate-limit liên tiếp sẽ bị chặn IP

# === Cấu hình IP Filter ===
BAN_DURATION_SECONDS = 60            # Thời gian tự động chặn IP (giây)
WHITELIST_IPS = {"127.0.0.1", "::1"} # IP quản trị không bao giờ bị chặn (trừ khi gửi header giả lập)

# === Đường dẫn Database & Logs ===
DB_DIR = os.path.join(BASE_DIR, "database")
DB_PATH = os.path.join(DB_DIR, "ddos_experiment.db")

LOG_DIR = os.path.join(BASE_DIR, "logs")
LOG_FILE = os.path.join(LOG_DIR, "ddos_system.log")

EXPERIMENTS_DIR = os.path.join(BASE_DIR, "experiments")
RESULTS_CSV_PATH = os.path.join(EXPERIMENTS_DIR, "results.csv")
