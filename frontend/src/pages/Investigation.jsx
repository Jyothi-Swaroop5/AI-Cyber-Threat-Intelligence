const API_BASE_URL =
  window.location.hostname === "localhost" ||
  window.location.hostname === "127.0.0.1"
    ? "http://127.0.0.1:8000"
    : "https://ai-cyber-threat-intelligence-hxxp.onrender.com";
import { useState } from "react";
import axios from "axios";
import {
  Search,
  Shield,
  Globe,
  AlertTriangle,
  LoaderCircle,
  Info,
  MapPin,
  Activity
} from "lucide-react";

function Investigation() {
  const [ip, setIp] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  const analyzeIP = async () => {
    setError("");
    setResult(null);

    if (!ip.trim()) {
      setError("Please enter an IP address.");
      return;
    }

    setLoading(true);

    try {
    const response = await axios.post(
      `${API_BASE_URL}/api/analyze`,
      { ip: ip.trim() }
    );

    console.log("FRONTEND API RESPONSE:", response.data);
    console.log("THREAT SCORE:", response.data.threat_score);

    setResult(response.data);
    } catch (err) {
      const message =
        err.response?.data?.detail ||
        "Unable to connect to the backend. Check whether FastAPI is running.";

      setError(message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="investigation-page">

      <div className="investigation-heading">
        <div>
          <h1>IP Address Investigation</h1>
          <p>
            Analyze IP addresses using external threat intelligence,
            anomaly detection and AI agents.
          </p>
        </div>

        <div className="security-badge">
          <Shield size={17} />
          Threat Intelligence
        </div>
      </div>

      <div className="investigation-card">

        <div className="investigation-title">
          <Search size={25} />
          <div>
            <h2>Investigate an IP Address</h2>
            <p>Enter an IPv4 or IPv6 address to begin analysis.</p>
          </div>
        </div>

        <label>IP ADDRESS</label>

        <div className="investigation-form">

          <div className="investigation-input-wrap">
            <Globe size={20} />

            <input
              type="text"
              placeholder="Example: 8.8.8.8 or 192.168.1.1"
              value={ip}
              onChange={(e) => setIp(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") analyzeIP();
              }}
            />
          </div>

          <button onClick={analyzeIP} disabled={loading}>
            {loading ? (
              <>
                <LoaderCircle size={17} className="spin" />
                Analyzing
              </>
            ) : (
              <>
                <Search size={17} />
                Analyze IP
              </>
            )}
          </button>

        </div>

        {error && (
          <div className="investigation-error">
            <AlertTriangle size={17} />
            <span>{error}</span>
          </div>
        )}

        <div className="input-information">
          <Info size={16} />
          <span>
            Public IPs use external threat intelligence APIs.
            Private and local IPs are accepted, but external APIs
            are skipped for those addresses.
          </span>
        </div>

      </div>

      {result && (
        <div className="investigation-results">

          <div className="result-heading">
            <h2>Investigation Results</h2>
            <span className={`risk-badge ${result.risk_level?.toLowerCase()}`}>
              {result.risk_level} Risk
            </span>
          </div>

          <div className="result-grid">

            <div className="result-card">
              <Globe size={21} />
              <p>IP Address</p>
              <h3>{result.ip}</h3>
              <span>{result.ip_type}</span>
            </div>

<div className="result-card threat-score-card">
  <Activity size={21} />
  <p>Threat Score</p>

  <div
    className="threat-gauge"
    style={{
      "--score": `${Math.max(
        0,
        Math.min(100, Number(result.threat_score) || 0)
      )}%`
    }}
  >
    <div className="threat-gauge-inner">
      <strong>{result.threat_score}</strong>
      <span>/ 100</span>
    </div>
  </div>

  <span>{result.risk_level} Risk</span>
</div>

            <div className="result-card">
              <AlertTriangle size={21} />
              <p>Anomaly Score</p>
              <h3>{result.anomaly_score}</h3>
              <span>Autoencoder assessment</span>
            </div>

          </div>

          <div className="result-section">
            <h3>
              <Shield size={19} /> AI Multi-Agent Decisions
            </h3>

            <div className="agent-grid">
              <div className="agent-card">
                <span>Detection Agent</span>
                <strong>{result.detection_agent}</strong>
              </div>

              <div className="agent-card">
                <span>Response Agent</span>
                <strong>{result.response_agent}</strong>
              </div>

              <div className="agent-card">
                <span>Monitoring Agent</span>
                <strong>{result.monitoring_agent}</strong>
              </div>
            </div>

            <div className="final-decision">
              <span>Final Decision</span>
              <strong>{result.final_decision}</strong>
            </div>
          </div>

          <div className="result-section">
            <h3>
              <MapPin size={19} /> IP Intelligence & Location
            </h3>

            <div className="location-grid">
              <p><strong>City:</strong> {result.city || "Unknown"}</p>
              <p><strong>Region:</strong> {result.region || "Unknown"}</p>
              <p><strong>Country:</strong> {result.country || "Unknown"}</p>
              <p><strong>Country Code:</strong> {result.country_code || "Unknown"}</p>
              <p><strong>Postal Code:</strong> {result.postal || "Unknown"}</p>
              <p><strong>Timezone:</strong> {result.timezone || "Unknown"}</p>
              <p><strong>Latitude:</strong> {result.latitude ?? "Unknown"}</p>
              <p><strong>Longitude:</strong> {result.longitude ?? "Unknown"}</p>
              <p><strong>Organization:</strong> {result.organization || "Unknown"}</p>
              <p><strong>ISP:</strong> {result.isp || "Unknown"}</p>
              <p><strong>IP Type:</strong> {result.ip_type || "Unknown"}</p>
            </div>
          </div>


          <div className="result-section">
  <h3>
    <Shield size={19} /> External Intelligence Status
  </h3>

  <div className="api-status-grid">
    <div className="api-status-card">
      <span>AbuseIPDB</span>
      <strong>{result.abuseipdb_status || "Unknown"}</strong>
      <small>Abuse reputation</small>
    </div>

    <div className="api-status-card">
      <span>AlienVault OTX</span>
      <strong>{result.otx_status || "Unknown"}</strong>
      <small>Threat intelligence pulses</small>
    </div>

    <div className="api-status-card">
      <span>IP Geolocation</span>
      <strong>{result.location_status || "Unknown"}</strong>
      <small>Approximate location</small>
    </div>
  </div>

  <div className="location-grid">
    <p><strong>Abuse Score:</strong> {result.abuse_score ?? "N/A"}</p>
    <p><strong>Total Reports:</strong> {result.total_reports ?? "N/A"}</p>
    <p><strong>OTX Pulses:</strong> {result.otx_pulses ?? "N/A"}</p>
    <p><strong>Last Reported:</strong> {result.last_reported || "Unknown"}</p>
  </div>
</div>

          {result.warning && (
            <div className="input-information">
              <Info size={16} />
              <span>{result.warning}</span>
            </div>
          )}

          <div className="input-information">
            <Info size={16} />
            <span>
              API Messages:{" "}
              {result.api_errors
                ? typeof result.api_errors === "string"
                  ? result.api_errors
                  : JSON.stringify(result.api_errors)
                : "None"}
            </span>
          </div>

        </div>
      )}

      <div className="investigation-features">

        <div className="investigation-feature">
          <Shield size={23} />
          <h3>Threat Intelligence</h3>
          <p>AbuseIPDB and AlienVault OTX reputation information.</p>
        </div>

        <div className="investigation-feature">
          <AlertTriangle size={23} />
          <h3>Anomaly Detection</h3>
          <p>Autoencoder-based anomaly assessment.</p>
        </div>

        <div className="investigation-feature">
          <Globe size={23} />
          <h3>IP Geolocation</h3>
          <p>Approximate geographic information for public IPs.</p>
        </div>

      </div>

    </div>
  );
}

export default Investigation;