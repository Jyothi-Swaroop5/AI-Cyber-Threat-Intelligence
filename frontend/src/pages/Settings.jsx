import { useEffect, useState } from "react";
import axios from "axios";

import {
  Settings,
  Server,
  Database,
  ShieldCheck,
  RefreshCw,
  KeyRound,
  Globe,
  Info,
} from "lucide-react";

const API = "https://ai-cyber-threat-intelligence-hxxp.onrender.com";

function SettingsPage() {
  const [connected, setConnected] = useState(false);
  const [loading, setLoading] = useState(true);
  const [recordCount, setRecordCount] = useState(0);
  const [lastChecked, setLastChecked] = useState("");


const checkBackend = async () => {
  try {
    setLoading(true);

    const response = await axios.get(`${API}/api/health`, {
      timeout: 15000,
    });

    if (response.data?.status === "online") {
      setConnected(true);
      setLastChecked(new Date().toLocaleString());
    } else {
      setConnected(false);
    }
  } catch (error) {
    console.error("Backend health check failed:", error);
    setConnected(false);
  } finally {
    setLoading(false);
  }
};

  useEffect(() => {
    checkBackend();
  }, []);

  return (
    <div className="settings-page">

      {/* HEADER */}

      <div className="settings-header">
        <div>
          <span className="settings-label">SYSTEM CONFIGURATION</span>
          <h1>Settings</h1>
          <p>Monitor system connectivity and configuration information.</p>
        </div>

        <button
          className="settings-refresh"
          onClick={checkBackend}
          disabled={loading}
        >
          <RefreshCw size={16} />
          Refresh Status
        </button>
      </div>

      {/* BACKEND */}

      <div className="settings-section">
        <h2><Server size={20} /> Backend Connection</h2>

        <div className="settings-card">
          <div>
            <strong>FastAPI Backend</strong>
            <p>{API}</p>
          </div>

          <span className={connected ? "settings-connected" : "settings-disconnected"}>
            {loading ? "Checking..." : connected ? "Connected" : "Disconnected"}
          </span>
        </div>

        <small>
          Last checked: {lastChecked || "Not checked"}
        </small>
      </div>

      {/* DATABASE */}

      <div className="settings-section">
        <h2><Database size={20} /> Database Information</h2>

        <div className="settings-card">
          <div>
            <strong>SQLite Database</strong>
            <p>Local investigation history storage</p>
          </div>

          <strong>{connected ? `${recordCount} Records` : "Unavailable"}</strong>
        </div>
      </div>

      {/* API CONFIGURATION */}

      <div className="settings-section">
        <h2><KeyRound size={20} /> API Configuration</h2>

        <div className="settings-card">
          <div>
            <strong>AbuseIPDB API</strong>
            <p>IP reputation and abuse reports</p>
          </div>

          <span className="settings-info">
            Configure in backend .env
          </span>
        </div>

        <div className="settings-card">
          <div>
            <strong>AlienVault OTX API</strong>
            <p>Open threat intelligence information</p>
          </div>

          <span className="settings-info">
            Configure in backend .env
          </span>
        </div>

        <div className="settings-notice">
          <Info size={18} />
          API keys must be stored in the backend .env file.
          Never expose secret API keys in frontend code or GitHub.
        </div>
      </div>

      {/* SYSTEM INFORMATION */}

      <div className="settings-section">
        <h2><Globe size={20} /> System Information</h2>

        <div className="settings-card">
          <div>
            <strong>Application</strong>
            <p>AI Cyber Threat Intelligence System</p>
          </div>
          <span>Version 1.0.0</span>
        </div>

        <div className="settings-card">
          <div>
            <strong>Frontend</strong>
            <p>React + Vite</p>
          </div>
          <span>Active</span>
        </div>

        <div className="settings-card">
          <div>
            <strong>Backend</strong>
            <p>Python + FastAPI</p>
          </div>
          <span>API Service</span>
        </div>
      </div>

      {/* SECURITY */}

      <div className="settings-security">
        <ShieldCheck size={22} />

        <div>
          <strong>Security Information</strong>
          <p>
            This application provides threat assessment and
            simulated defense recommendations. It does not
            perform actual network isolation or blocking.
          </p>
        </div>
      </div>

      <div className="settings-footer">
        AI Cyber Threat Intelligence System · Settings
      </div>

    </div>
  );
}

export default SettingsPage;