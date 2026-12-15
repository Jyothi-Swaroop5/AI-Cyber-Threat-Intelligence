# AI Cyber Threat Intelligence - analysis engine
# Adapted from the original project logic for the FastAPI backend.

import warnings
import os
import ipaddress

import requests
import numpy as np
import tensorflow as tf
import gymnasium as gym
from gymnasium import spaces
from stable_baselines3 import PPO
from tensorflow.keras import Model
from tensorflow.keras.layers import Input, Dense
from dotenv import load_dotenv

from database import save_to_database, get_ip_history_stats

load_dotenv()
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_KEY", "").strip()
OTX_KEY = os.getenv("OTX_KEY", "").strip()

warnings.filterwarnings("ignore")
np.random.seed(42)
tf.random.set_seed(42)

# 5. IP validation
def validate_ip(raw_ip):
    """Validate IPv4/IPv6 and identify public versus local addresses."""
    ip = str(raw_ip).strip().strip('"').strip("'")

    try:
        ip_obj = ipaddress.ip_address(ip)
    except ValueError:
        return None, False, "Invalid IP address"

    if ip_obj.is_global:
        return ip_obj, True, "Public Global IP"

    if ip_obj.is_loopback:
        return ip_obj, False, "Loopback IP"

    if ip_obj.is_private:
        return ip_obj, False, "Private / Local IP"

    if ip_obj.is_link_local:
        return ip_obj, False, "Link-Local IP"

    return ip_obj, False, "Reserved or unsupported IP address"


# 6. External threat-intelligence APIs
def get_abuseipdb_data(ip):
    if not ABUSEIPDB_KEY:
        raise RuntimeError("AbuseIPDB API key not provided.")

    response = requests.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={
            "Key": ABUSEIPDB_KEY,
            "Accept": "application/json"
        },
        params={"ipAddress": ip, "maxAgeInDays": 90},
        timeout=20
    )
    response.raise_for_status()
    data = response.json().get("data", {})

    return {
        "abuse_score": data.get("abuseConfidenceScore"),
        "total_reports": data.get("totalReports"),
        "abuse_country": data.get("countryCode", "Unknown"),
        "isp": data.get("isp", "Unknown"),
        "last_reported": data.get("lastReportedAt", "Unknown")
    }


def get_otx_data(ip):
    if not OTX_KEY:
        raise RuntimeError("AlienVault OTX API key not provided.")

    ip_obj = ipaddress.ip_address(ip)
    indicator_type = "IPv6" if ip_obj.version == 6 else "IPv4"

    response = requests.get(
        f"https://otx.alienvault.com/api/v1/indicators/"
        f"{indicator_type}/{ip}/general",
        headers={"X-OTX-API-KEY": OTX_KEY},
        timeout=20
    )
    response.raise_for_status()
    data = response.json()

    return {
        "otx_pulses": data.get("pulse_info", {}).get("count", 0)
    }


# 7. IP geolocation API
# Geolocation is approximate and applies to public IP addresses only.
def get_ip_location(ip):
    """
    Get approximate public IP location.
    Primary: ipapi.co
    Backup: ipwho.is
    """

    # Primary geolocation API
    try:
        response = requests.get(
            f"https://ipapi.co/{ip}/json/",
            timeout=15
        )
        response.raise_for_status()

        data = response.json()

        if not data.get("error") and data.get("latitude") is not None:
            return {
                "city": data.get("city") or "Unknown",
                "region": data.get("region") or "Unknown",
                "country": data.get("country_name") or "Unknown",
                "country_code": data.get("country_code") or "",
                "latitude": data.get("latitude"),
                "longitude": data.get("longitude"),
                "postal_code": data.get("postal") or "Unknown",
                "timezone": data.get("timezone") or "Unknown",
                "organization": data.get("org") or "Unknown"
            }

    except Exception:
        pass

    # Backup geolocation API
    try:
        response = requests.get(
            f"https://ipwho.is/{ip}",
            timeout=15
        )
        response.raise_for_status()

        data = response.json()

        if not data.get("success"):
            raise RuntimeError(
                data.get("message", "Backup geolocation failed")
            )

        return {
            "city": data.get("city") or "Unknown",
            "region": data.get("region") or "Unknown",
            "country": data.get("country") or "Unknown",
            "country_code": data.get("country_code") or "",
            "latitude": data.get("latitude"),
            "longitude": data.get("longitude"),
            "postal_code": data.get("postal") or "Unknown",
            "timezone": (
                data.get("timezone", {}).get("id", "Unknown")
            ),
            "organization": (
                data.get("connection", {}).get("isp", "Unknown")
            )
        }

    except Exception as error:
        raise RuntimeError(
            f"Both geolocation APIs failed. Backup error: {error}"
        )

def empty_ip_result(ip):
    """Return a consistent result structure for every IP analysis."""
    return {
        "ip": ip,
        "ip_type": "Unknown",
        "abuseipdb_status": "Skipped",
        "otx_status": "Skipped",
        "location_status": "Skipped",
        "abuse_score": None,
        "total_reports": None,
        "abuse_country": "Unknown",
        "isp": "Unknown",
        "last_reported": "Unknown",
        "otx_pulses": None,
        "city": "Unknown",
        "region": "Unknown",
        "country": "Unknown",
        "country_code": "",
        "latitude": None,
        "longitude": None,
        "postal_code": "Unknown",
        "timezone": "Unknown",
        "organization": "Unknown",
        "api_errors": "None"
    }


def collect_threat_data(ip):
    """Collect external intelligence for a public IP address."""
    result = empty_ip_result(ip)
    result["ip_type"] = "Public Global IP"
    errors = []

    try:
        result.update(get_abuseipdb_data(ip))
        result["abuseipdb_status"] = "Success"
    except Exception as error:
        result["abuseipdb_status"] = "Failed"
        errors.append("AbuseIPDB: " + str(error))

    try:
        result.update(get_otx_data(ip))
        result["otx_status"] = "Success"
    except Exception as error:
        result["otx_status"] = "Failed"
        errors.append("AlienVault OTX: " + str(error))

    try:
        result.update(get_ip_location(ip))
        result["location_status"] = "Success"
    except Exception as error:
        result["location_status"] = "Failed"
        errors.append("Geolocation: " + str(error))

    result["api_errors"] = " | ".join(errors) if errors else "None"
    return result


def process_ip(ip):
    """
    Public IP: query external APIs.
    Local/private IP: accept the address but skip public-IP APIs.
    This does not scan the user's device or local network.
    """
    ip_obj, is_public, ip_type = validate_ip(ip)

    if ip_obj is None:
        return None

    if is_public:
        result = collect_threat_data(str(ip_obj))
        result["ip_type"] = ip_type
        result["is_local"] = False
        return result

    if ip_type in ("Loopback IP", "Private / Local IP", "Link-Local IP"):
        result = empty_ip_result(str(ip_obj))
        result["ip_type"] = ip_type
        result["is_local"] = True
        result["abuseipdb_status"] = "Skipped - Local IP"
        result["otx_status"] = "Skipped - Local IP"
        result["location_status"] = "Skipped - Local IP"
        result["api_errors"] = (
            "External threat-intelligence and geolocation APIs are skipped "
            "for local/private addresses."
        )
        return result

    return None


# 8. Autoencoder anomaly detector
# IMPORTANT: synthetic benign training data is used for this prototype.
benign_data = np.clip(
    np.random.normal(0.15, 0.08, size=(4000, 6)),
    0,
    1
).astype(np.float32)

input_layer = Input(shape=(6,))
encoded = Dense(4, activation="relu")(input_layer)
encoded = Dense(2, activation="relu")(encoded)
decoded = Dense(4, activation="relu")(encoded)
decoded = Dense(6, activation="sigmoid")(decoded)

autoencoder = Model(input_layer, decoded)
autoencoder.compile(optimizer="adam", loss="mse")
autoencoder.fit(
    benign_data,
    benign_data,
    epochs=8,
    batch_size=64,
    validation_split=0.1,
    verbose=0
)

calibration_reconstruction = autoencoder.predict(
    benign_data[:800], verbose=0
)
calibration_errors = np.mean(
    (benign_data[:800] - calibration_reconstruction) ** 2,
    axis=1
)
anomaly_threshold = max(
    float(np.percentile(calibration_errors, 95)),
    1e-8
)


def calculate_anomaly_score(features):
    """Return normalized reconstruction error between 0 and 1."""
    features = np.asarray(
        features, dtype=np.float32
    ).reshape(1, -1)

    reconstructed = autoencoder.predict(features, verbose=0)
    error = float(np.mean((features - reconstructed) ** 2))

    return float(np.clip(error / anomaly_threshold, 0, 1))


print("Autoencoder trained; anomaly function is ready.")


# 9. Feature preparation and threat scoring
def safe_number(value, default=0.0):
    try:
        if value is None:
            return default
        number = float(value)
        if not np.isfinite(number):
            return default
        return number
    except (TypeError, ValueError):
        return default


def prepare_features(data, anomaly_score=0.0):
    abuse = safe_number(data.get("abuse_score")) / 100.0
    reports = safe_number(data.get("total_reports"))
    pulses = safe_number(data.get("otx_pulses"))

    reports = (
        np.log1p(max(reports, 0)) / np.log1p(1000)
    )
    pulses = (
        np.log1p(max(pulses, 0)) / np.log1p(100)
    )

    count, average_score = get_ip_history_stats(data["ip"])
    historical_risk = (
        safe_number(average_score) / 100.0
        if average_score is not None else 0.0
    )
    repeat_count = min(count / 10.0, 1.0)

    return np.array([
        np.clip(abuse, 0, 1),
        np.clip(reports, 0, 1),
        np.clip(pulses, 0, 1),
        np.clip(anomaly_score, 0, 1),
        np.clip(historical_risk, 0, 1),
        np.clip(repeat_count, 0, 1)
    ], dtype=np.float32)


def calculate_threat_score(data, anomaly_score):

    print("\n===== THREAT SCORE DEBUG =====")
    print("IP:", data.get("ip"))
    print("AbuseIPDB Status:", data.get("abuseipdb_status"))
    print("OTX Status:", data.get("otx_status"))
    print("Abuse Score:", data.get("abuse_score"))
    print("Total Reports:", data.get("total_reports"))
    print("OTX Pulses:", data.get("otx_pulses"))

    if data.get("is_local"):
        print("Local IP detected. Score: 0")
        return 0.0

    components = []

    if data.get("abuseipdb_status") == "Success":
        if data.get("abuse_score") is not None:
            components.append((
                0.60,
                np.clip(
                    safe_number(data["abuse_score"]) / 100.0,
                    0, 1
                )
            ))

        if data.get("total_reports") is not None:
            reports = max(
                safe_number(data["total_reports"]), 0
            )
            value = np.log1p(reports) / np.log1p(1000)
            components.append((0.20, min(value, 1)))

    if data.get("otx_status") == "Success":
        if data.get("otx_pulses") is not None:
            pulses = max(
                safe_number(data["otx_pulses"]), 0
            )
            value = np.log1p(pulses) / np.log1p(100)
            components.append((0.20, min(value, 1)))

    if not components:
        print("No threat intelligence available.")
        return 0.0

    weight_sum = sum(weight for weight, _ in components)

    weighted_score = sum(
        weight * value for weight, value in components
    )

    final_score = round(
        100 * weighted_score / weight_sum, 2
    )

    print("Components:", components)
    print("Calculated Threat Score:", final_score)
    print("==============================\n")

    return final_score

def classify_risk(score):
    if score < 20:
        return "Low"
    if score < 50:
        return "Medium"
    if score < 75:
        return "High"
    return "Critical"


# 10. Reinforcement-learning environment and three PPO agents
# These agents are independently trained on synthetic demonstration data.
class CyberSecurityEnv(gym.Env):
    def __init__(self, task):
        super().__init__()
        self.task = task
        self.observation_space = spaces.Box(
            low=0, high=1, shape=(6,), dtype=np.float32
        )
        self.action_space = spaces.Discrete(3)
        self.state = np.zeros(6, dtype=np.float32)
        self.true_risk = 0

    def reset(self, seed=None, options=None):
        super().reset(seed=seed)

        self.true_risk = int(
            self.np_random.choice(
                [0, 1, 2],
                p=[0.5, 0.3, 0.2]
            )
        )

        mean = [0.10, 0.45, 0.85][self.true_risk]
        self.state = np.clip(
            self.np_random.normal(mean, 0.12, size=6),
            0,
            1
        ).astype(np.float32)

        return self.state, {}

    def step(self, action):
        reward = (
            2.0 if int(action) == self.true_risk else -2.0
        )

        if (
            self.task == "response"
            and int(action) == 2
            and self.true_risk == 0
        ):
            reward -= 1.0

        terminated = True
        truncated = False

        return self.state, reward, terminated, truncated, {}


print("Training three PPO agents (this may take a few minutes)...")

env1 = CyberSecurityEnv("detection")
env2 = CyberSecurityEnv("response")
env3 = CyberSecurityEnv("monitoring")

agent1 = PPO(
    "MlpPolicy", env1, verbose=0,
    n_steps=128, batch_size=64,
    learning_rate=3e-4, seed=11
)
agent2 = PPO(
    "MlpPolicy", env2, verbose=0,
    n_steps=128, batch_size=64,
    learning_rate=3e-4, seed=22
)
agent3 = PPO(
    "MlpPolicy", env3, verbose=0,
    n_steps=128, batch_size=64,
    learning_rate=3e-4, seed=33
)

agent1.learn(total_timesteps=3000)
agent2.learn(total_timesteps=3000)
agent3.learn(total_timesteps=3000)

print("All three PPO agents trained.")


def multi_agent_decision(
    features,
    threat_score,
    insufficient_data=False
):
    action1, _ = agent1.predict(
        features, deterministic=True
    )
    action2, _ = agent2.predict(
        features, deterministic=True
    )
    action3, _ = agent3.predict(
        features, deterministic=True
    )

    detection_labels = {
        0: "Low",
        1: "Medium",
        2: "High"
    }

    response_labels = {
        0: "ALLOW",
        1: "MONITOR",
        2: "ISOLATE (SIMULATED)"
    }

    monitoring_labels = {
        0: "Normal Monitoring",
        1: "Enhanced Monitoring",
        2: "Critical Monitoring"
    }

    if insufficient_data:
        final_decision = "MONITOR"
        risk_level = "Insufficient Data"

    elif threat_score >= 75:
        final_decision = "ISOLATE (SIMULATED)"
        risk_level = "Critical"

    elif threat_score >= 50:
        final_decision = "ISOLATE (SIMULATED)"
        risk_level = "High"

    elif threat_score >= 20:
        final_decision = "MONITOR"
        risk_level = "Medium"

    else:
        final_decision = "ALLOW"
        risk_level = "Low"

    return {
        "detection_agent": detection_labels[int(action1)],
        "response_agent": response_labels[int(action2)],
        "monitoring_agent": monitoring_labels[int(action3)],
        "final_decision": final_decision,
        "risk_level": risk_level
    }




# 12. Main IP analysis
def analyze_ip(raw_ip):
    ip_obj, is_public, ip_type = validate_ip(raw_ip)

    if ip_obj is None:
        return {
            "error": "Invalid IP address. Example: 8.8.8.8 or 192.168.1.1."
        }

    if not is_public and ip_type not in (
        "Loopback IP",
        "Private / Local IP",
        "Link-Local IP"
    ):
        return {
            "error": "This is a reserved or unsupported IP address."
        }

    ip = str(ip_obj)
    data = process_ip(ip)

    if data is None:
        return {"error": "Unable to process this IP address."}

    # Local IPs are accepted and recorded, but not queried externally.
    if data.get("is_local"):
        anomaly_score = 0.0
        features = np.zeros(6, dtype=np.float32)
        threat_score = 0.0
        data["warning"] = (
            "Local/private IP accepted. External APIs were skipped. "
            "This application does not scan the device or local network."
        )
    else:
        initial_features = prepare_features(data, 0.0)
        anomaly_score = calculate_anomaly_score(initial_features)
        features = prepare_features(data, anomaly_score)
        threat_score = calculate_threat_score(
            data, anomaly_score
        )

        if (
            data["abuseipdb_status"] != "Success"
            and data["otx_status"] != "Success"
        ):
            data["warning"] = (
                "Both threat-intelligence APIs were unavailable. "
                "Results are incomplete; check API keys, quota and internet."
            )

    insufficient_data = (
        not data.get("is_local")
        and data.get("abuseipdb_status") != "Success"
        and data.get("otx_status") != "Success"
    )

    agents = multi_agent_decision(
        features,
        threat_score,
        insufficient_data
    )

    save_to_database(
        data, threat_score, anomaly_score, agents
    )
    return {
        **data,
        "threat_score": threat_score,
        "anomaly_score": round(float(anomaly_score), 4),
        **agents
    }


